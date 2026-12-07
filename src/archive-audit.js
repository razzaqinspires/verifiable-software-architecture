import { constants, createReadStream } from 'node:fs';
import { open, lstat, realpath, mkdir, rename, unlink } from 'node:fs/promises';
import { createHash, randomUUID } from 'node:crypto';
import { createGunzip } from 'node:zlib';
import { Transform } from 'node:stream';
import path from 'node:path';

const BLOCK = 512;
const MAX_ENTRIES = 100_000;
const MAX_FILE_BYTES = 512 * 1024 * 1024;
const MAX_TOTAL_BYTES = 1024 * 1024 * 1024;
const MAX_COMPRESSED_BYTES = 512 * 1024 * 1024;
const MAX_METADATA_BYTES = 1024 * 1024;

class ByteReader {
  constructor(stream) { this.iterator = stream[Symbol.asyncIterator](); this.buffer = Buffer.alloc(0); this.done = false; }
  async read(size) {
    while (this.buffer.length < size && !this.done) {
      const next = await this.iterator.next();
      if (next.done) { this.done = true; break; }
      this.buffer = this.buffer.length ? Buffer.concat([this.buffer, next.value]) : Buffer.from(next.value);
    }
    if (this.buffer.length < size) return null;
    const result = this.buffer.subarray(0, size);
    this.buffer = this.buffer.subarray(size);
    return result;
  }
  async skip(size) {
    let remaining = size;
    while (remaining > 0) {
      const part = await this.read(Math.min(remaining, 64 * 1024));
      if (!part) throw new Error('Truncated tar payload');
      remaining -= part.length;
    }
  }
  async drainZeroes() {
    if (this.buffer.some(byte => byte !== 0)) throw new Error('Non-zero data after tar end marker');
    while (!this.done) {
      const next = await this.iterator.next();
      if (next.done) { this.done = true; break; }
      if (next.value.some(byte => byte !== 0)) throw new Error('Non-zero data after tar end marker');
    }
  }
}
function field(buffer) {
  const end = buffer.indexOf(0);
  return buffer.subarray(0, end < 0 ? buffer.length : end).toString('utf8').trim();
}
function octal(buffer, label) {
  const raw = field(buffer).trim();
  if (!raw) return 0;
  if (!/^[0-7]+$/.test(raw)) throw new Error('Invalid or unsupported tar ' + label);
  const value = Number.parseInt(raw, 8);
  if (!Number.isSafeInteger(value) || value < 0) throw new Error('Invalid tar ' + label);
  return value;
}
function checksum(header) {
  const expected = octal(header.subarray(148, 156), 'header checksum');
  let sum = 0;
  for (let i = 0; i < BLOCK; i++) sum += i >= 148 && i < 156 ? 32 : header[i];
  if (sum !== expected) throw new Error('Tar header checksum mismatch');
}
function parsePax(payload) {
  const result = {};
  let offset = 0;
  while (offset < payload.length) {
    const space = payload.indexOf(32, offset);
    if (space < 0) throw new Error('Malformed PAX record length');
    const lengthText = payload.subarray(offset, space).toString('ascii');
    if (!/^[1-9]\d*$/.test(lengthText)) throw new Error('Malformed PAX record length');
    const length = Number(lengthText);
    if (!Number.isSafeInteger(length) || length < space - offset + 2 || offset + length > payload.length) throw new Error('PAX record exceeds metadata bounds');
    const record = payload.subarray(space + 1, offset + length - 1).toString('utf8');
    const equals = record.indexOf('=');
    if (equals <= 0) throw new Error('Malformed PAX key/value record');
    result[record.slice(0, equals)] = record.slice(equals + 1);
    offset += length;
  }
  return result;
}
function safeArchivePath(value, directory = false) {
  if (typeof value !== 'string' || !value || value.includes('\0') || value.includes('\\')) throw new Error('Invalid archive path');
  if (value.startsWith('/') || /^[A-Za-z]:/.test(value)) throw new Error('Absolute archive path is forbidden');
  const normalized = path.posix.normalize(value.replace(/^\.\//, ''));
  if (normalized === '..' || normalized.startsWith('../') || normalized.startsWith('/')) throw new Error('Archive path traversal detected');
  if (normalized === '.' && !directory) throw new Error('File entry cannot target archive root');
  return directory ? normalized.replace(/\/+$/, '') : normalized;
}
function safeLinkTarget(entryPath, target, hardlink) {
  if (!target || target.includes('\0') || target.includes('\\') || target.startsWith('/') || /^[A-Za-z]:/.test(target)) {
    throw new Error('Unsafe archive link target');
  }
  const resolved = hardlink ? path.posix.normalize(target) : path.posix.normalize(path.posix.join(path.posix.dirname(entryPath), target));
  if (resolved === '..' || resolved.startsWith('../') || resolved.startsWith('/')) throw new Error('Archive link escapes extraction root');
}
function parseHeader(header) {
  checksum(header);
  const name = field(header.subarray(0, 100));
  const prefix = field(header.subarray(345, 500));
  const fullName = prefix ? prefix + '/' + name : name;
  const type = String.fromCharCode(header[156] || 48);
  return { name: fullName, link: field(header.subarray(157, 257)), size: octal(header.subarray(124, 136), 'size'), type };
}
function isZero(block) { return block.every(byte => byte === 0); }

export async function inspectTarArchive(filename, options = {}) {
  const maxEntries = options.maxEntries ?? MAX_ENTRIES;
  const maxFileBytes = options.maxFileBytes ?? MAX_FILE_BYTES;
  const maxTotalBytes = options.maxTotalBytes ?? MAX_TOTAL_BYTES;
  const maxCompressedBytes = options.maxCompressedBytes ?? MAX_COMPRESSED_BYTES;
  if (!Number.isSafeInteger(maxCompressedBytes) || maxCompressedBytes < 1) throw new Error('Invalid compressed archive size limit');
  const absolute = path.resolve(filename);
  const beforePath = await lstat(absolute, { bigint: true });
  if (beforePath.isSymbolicLink() || !beforePath.isFile()) throw new Error('Archive must be a regular non-symlink file');
  if (beforePath.size > BigInt(maxCompressedBytes)) throw new Error('Compressed archive size limit exceeded');
  const gzip = /\.(tgz|tar\.gz)$/i.test(absolute);
  if (!gzip && !/\.tar$/i.test(absolute)) throw new Error('Archive extension must be .tar, .tgz or .tar.gz');
  const handle = await open(absolute, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  try {
    const before = await handle.stat({ bigint: true });
    if (before.dev !== beforePath.dev || before.ino !== beforePath.ino || before.size !== beforePath.size) throw new Error('Archive identity changed before inspection');
    const magic = Buffer.alloc(2);
    const first = await handle.read(magic, 0, 2, 0);
    if (gzip && (first.bytesRead !== 2 || magic[0] !== 0x1f || magic[1] !== 0x8b)) throw new Error('Expected gzip-compressed tar archive');
    if (!gzip && first.bytesRead === 2 && magic[0] === 0x1f && magic[1] === 0x8b) throw new Error('Gzip data must use .tgz or .tar.gz extension');
    const hash = createHash('sha256');
    const hashing = new Transform({ transform(chunk, encoding, callback) { hash.update(chunk); callback(null, chunk); } });
    const raw = createReadStream(absolute, { fd: handle.fd, autoClose: false, start: 0 });
    const hashed = raw.pipe(hashing);
    const decoded = gzip ? hashed.pipe(createGunzip()) : hashed;
    const reader = new ByteReader(decoded);
    const seen = new Set();
    let entries = 0, totalBytes = 0, files = 0, directories = 0, links = 0;
    let localPax = {}, globalPax = {}, longName = null, longLink = null, ended = false;
    while (true) {
      const block = await reader.read(BLOCK);
      if (!block) throw new Error('Tar archive is missing end-of-archive markers');
      if (isZero(block)) {
        const second = await reader.read(BLOCK);
        if (!second || !isZero(second)) throw new Error('Tar archive must contain two end-of-archive blocks');
        ended = true;
        await reader.drainZeroes();
        break;
      }
      const header = parseHeader(block);
      let size = header.size;
      if (['x','g','L','K'].includes(header.type)) {
        if (size > MAX_METADATA_BYTES) throw new Error('Tar metadata entry exceeds size limit');
        const payload = size ? await reader.read(size) : Buffer.alloc(0);
        if (size && !payload) throw new Error('Truncated tar metadata payload');
        const padding = (BLOCK - (size % BLOCK)) % BLOCK;
        if (padding) await reader.skip(padding);
        if (header.type === 'x') { localPax = parsePax(payload); continue; }
        if (header.type === 'g') { globalPax = { ...globalPax, ...parsePax(payload) }; continue; }
        if (header.type === 'L') { longName = payload.toString('utf8').replace(/\0+$/, '').replace(/\n$/, ''); continue; }
        if (header.type === 'K') { longLink = payload.toString('utf8').replace(/\0+$/, '').replace(/\n$/, ''); continue; }
      }

      const pax = { ...globalPax, ...localPax };
      const name = pax.path ?? longName ?? header.name;
      const link = pax.linkpath ?? longLink ?? header.link;
      if (pax.size !== undefined) {
        if (!/^\d+$/.test(pax.size) || !Number.isSafeInteger(Number(pax.size))) throw new Error('Invalid PAX size');
        size = Number(pax.size);
        if (size !== header.size) throw new Error('PAX size override is not supported safely');
      }
      const directory = header.type === '5';
      const entryPath = safeArchivePath(name, directory);
      if (seen.has(entryPath)) throw new Error('Duplicate archive path: ' + entryPath);
      seen.add(entryPath);
      entries += 1;
      if (entries > maxEntries) throw new Error('Archive entry count limit exceeded');
      if (size > maxFileBytes) throw new Error('Archive file size limit exceeded');
      if (['0','\0','7'].includes(header.type)) { files += 1; totalBytes += size; }
      else if (directory) { directories += 1; if (size !== 0) throw new Error('Directory entry must have zero size'); }
      else if (header.type === '1' || header.type === '2') {
        safeLinkTarget(entryPath, link, header.type === '1');
        links += 1;
        if (size !== 0) throw new Error('Link entry must have zero size');
      } else throw new Error('Unsupported tar entry type: ' + header.type);
      if (totalBytes > maxTotalBytes) throw new Error('Archive expanded-size limit exceeded');
      localPax = {}; longName = null; longLink = null;
      if (size) await reader.skip(size);
      const rest = (BLOCK - (size % BLOCK)) % BLOCK;
      if (rest) await reader.skip(rest);
    }
    const after = await handle.stat({ bigint: true });
    const afterPath = await lstat(absolute, { bigint: true });
    if (before.dev !== after.dev || before.ino !== after.ino || before.size !== after.size ||
        before.mtimeNs !== after.mtimeNs || before.ctimeNs !== after.ctimeNs ||
        afterPath.isSymbolicLink() || afterPath.dev !== before.dev || afterPath.ino !== before.ino) {
      throw new Error('Archive changed during inspection');
    }
    if (!ended) throw new Error('Tar archive did not terminate cleanly');
    return { path: absolute, compressedBytes: Number(before.size), sha256: hash.digest('hex'),
      entries, files, directories, links, expandedBytes: totalBytes, format: gzip ? 'tar+gzip' : 'tar',
      limits: { maxEntries, maxFileBytes, maxTotalBytes, maxCompressedBytes }, valid: true };
  } catch (error) {
    throw error;
  } finally { await handle.close(); }
}

export async function auditArchives(directory, artifactPaths, options = {}) {
  if (!Array.isArray(artifactPaths) || artifactPaths.length === 0) throw new Error('archive-audit requires at least one --artifact path');
  const root = await realpath(path.resolve(directory));
  const results = [];
  for (const value of artifactPaths) {
    const file = path.resolve(root, value);
    const relative = path.relative(root, file);
    if (!relative || relative === '..' || relative.startsWith('..' + path.sep) || path.isAbsolute(relative)) {
      results.push({ artifact: value, status: 'unsafe-path', error: 'Artifact path must remain inside project root' });
      continue;
    }
    try {
      const result = await inspectTarArchive(file, options);
      results.push({ artifact: value, status: 'valid', ...result, path: relative.split(path.sep).join('/') });
    } catch (error) {
      results.push({ artifact: value, status: 'invalid', error: error.message });
    }
  }
  const failed = results.filter(item => item.status !== 'valid').length;
  const report = { format: 'vsa-archive-audit/v1', summary: { artifacts: results.length, valid: results.length - failed, failed, passed: failed === 0 }, artifacts: results };
  const evidence = path.resolve(root, '.vsa');
  const output = path.resolve(root, options.out ?? '.vsa/archive-audit.json');
  const relOut = path.relative(evidence, output);
  if (!relOut || relOut === '..' || relOut.startsWith('..' + path.sep) || path.isAbsolute(relOut)) throw new Error('Evidence output must remain inside .vsa/');
  await mkdir(evidence, { recursive: true });
  const evidenceStat = await lstat(evidence);
  if (evidenceStat.isSymbolicLink() || !evidenceStat.isDirectory() || !((await realpath(evidence)).startsWith(root + path.sep))) throw new Error('.vsa must be an in-project directory');
  await mkdir(path.dirname(output), { recursive: true });
  const realOutDir = await realpath(path.dirname(output));
  const realEvidence = await realpath(evidence);
  if (realOutDir !== realEvidence && !realOutDir.startsWith(realEvidence + path.sep)) throw new Error('Evidence output directory escapes .vsa/');
  const temp = path.join(realOutDir, '.archive-audit-' + randomUUID() + '.tmp');
  const handle = await open(temp, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0), 0o600);
  try { await handle.writeFile(JSON.stringify(report, null, 2) + '\n'); await handle.sync(); } finally { await handle.close(); }
  try { await rename(temp, output); } catch (error) { await unlink(temp).catch(() => {}); throw error; }
  return { report, destination: output };
}
