import { createHash, randomUUID } from 'node:crypto';
import { constants } from 'node:fs';
import { open, lstat, realpath, mkdir, rename, unlink } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const algorithms = { sha256: 32, sha384: 48, sha512: 64 };
const rank = { sha256: 1, sha384: 2, sha512: 3 };
const inside = (root, file) => {
  const rel = path.relative(root, file);
  return rel !== '' && rel !== '..' && !rel.startsWith('..' + path.sep) && !path.isAbsolute(rel);
};
function sri(value) {
  if (typeof value !== 'string' || !value.trim()) return { status: 'missing-integrity' };
  const list = [];
  for (const token of value.trim().split(/\s+/)) {
    const match = /^([A-Za-z0-9]+)-([A-Za-z0-9+/]+={0,2})(?:\?.*)?$/.exec(token);
    if (!match) return { status: 'malformed-integrity' };
    const [, alg, encoded] = match;
    const bytes = Buffer.from(encoded, 'base64');
    if (bytes.toString('base64') !== encoded) return { status: 'malformed-integrity' };
    if (algorithms[alg]) {
      if (bytes.length !== algorithms[alg]) return { status: 'malformed-integrity' };
      list.push({ alg, encoded });
    }
  }
  if (!list.length) return { status: 'unsupported-integrity' };
  const strongest = Math.max(...list.map(x => rank[x.alg]));
  return { status: 'ready', list: list.filter(x => rank[x.alg] === strongest) };
}
function parsePnpm(text) {
  const version = /^lockfileVersion:\s*['"]?(\d+)/m.exec(text)?.[1];
  if (!['6', '9'].includes(version)) throw new Error('Supported pnpm lockfile versions: v6 and v9');
  const lines = text.split(/\r?\n/), out = [];
  let section = false, current = null, resolution = false;
  for (const line of lines) {
    const trimmed = line.trim(), indent = line.length - line.trimStart().length;
    if (trimmed === 'packages:') { section = true; current = null; continue; }
    if (section && indent === 0 && trimmed && !trimmed.startsWith('#')) { if (current?.resolved?.startsWith('file:')) out.push(current); section = false; current = null; }
    if (!section || !trimmed || trimmed.startsWith('#')) continue;
    if (indent === 2 && trimmed.endsWith(':')) {
      if (current?.resolved?.startsWith('file:')) out.push(current);
      current = { package: trimmed.slice(0, -1).replace(/^['"]|['"]$/g, '') };
      resolution = false;
      continue;
    }
    if (!current) continue;
    if (indent === 4 && trimmed.startsWith('resolution:')) {
      resolution = true;
      const raw = trimmed.slice(11).trim();
      if (raw.startsWith('{')) {
        for (const pair of raw.slice(1, -1).split(',')) {
          const m = /^\s*([^:]+):\s*(.*?)\s*$/.exec(pair);
          if (m) current[m[1].trim() === 'integrity' ? 'integrity' : 'resolved'] = m[2].replace(/^['"]|['"]$/g, '');
        }
      }
      continue;
    }
    if (resolution && indent >= 6) {
      const m = /^(tarball|path|integrity):\s*(.*?)\s*$/.exec(trimmed);
      if (m) current[m[1] === 'integrity' ? 'integrity' : 'resolved'] = m[2].replace(/^['"]|['"]$/g, '');
    } else if (indent <= 4) resolution = false;
  }
  if (current?.resolved?.startsWith('file:')) out.push(current);
  return out;
}
function parseYarn(text) {
  if (!/^#\s*yarn lockfile v1\s*$/m.test(text)) throw new Error('Only Yarn Classic lockfile v1 is supported; Berry checksum is a different format');
  const out = [];
  let current = null;
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim(), indent = line.length - line.trimStart().length;
    if (!trimmed || trimmed.startsWith('#')) continue;
    if (indent === 0 && trimmed.endsWith(':')) {
      if (current?.resolved?.startsWith('file:')) out.push(current);
      current = { package: trimmed.slice(0, -1) };
    } else if (current && indent === 2) {
      const m = /^(resolved|integrity)\s+(.+)$/.exec(trimmed);
      if (m) current[m[1]] = m[2].replace(/^['"]|['"]$/g, '');
    }
  }
  if (current?.resolved?.startsWith('file:')) out.push(current);
  return out;
}
function localPath(root, value) {
  if (typeof value !== 'string' || !value.startsWith('file:')) throw new Error('Not a local file reference');
  let file;
  if (value.startsWith('file://')) {
    const url = new URL(value);
    if (url.search || url.hash) throw new Error('Unsupported file URL query or fragment');
    file = fileURLToPath(url);
  } else {
    const raw = decodeURIComponent(value.slice(5).split(/[?#]/, 1)[0]);
    if (!raw || raw.includes('\0')) throw new Error('Invalid file path');
    file = path.isAbsolute(raw) ? raw : path.resolve(root, raw);
  }
  file = path.resolve(file);
  if (!inside(root, file)) throw new Error('Artifact path escapes project root');
  return file;
}
async function measure(root, file) {
  const realRoot = await realpath(root), real = await realpath(file);
  if (!inside(realRoot, real)) throw new Error('Resolved artifact escapes project root');
  const beforePath = await lstat(file, { bigint: true });
  if (beforePath.isSymbolicLink() || !beforePath.isFile()) throw new Error('Artifact must be a regular non-symlink file');
  const handle = await open(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  try {
    const before = await handle.stat({ bigint: true });
    const same = (a,b) => a.dev === b.dev && a.ino === b.ino && a.size === b.size && a.mtimeNs === b.mtimeNs && a.ctimeNs === b.ctimeNs;
    if (!same(before, beforePath)) throw new Error('Artifact identity changed before hashing');
    const hashers = Object.fromEntries(Object.keys(algorithms).map(a => [a, createHash(a)]));
    const buffer = Buffer.allocUnsafe(65536); let sizeBytes = 0;
    while (true) {
      const { bytesRead } = await handle.read(buffer, 0, buffer.length, null);
      if (!bytesRead) break;
      sizeBytes += bytesRead;
      for (const h of Object.values(hashers)) h.update(buffer.subarray(0, bytesRead));
    }
    const after = await handle.stat({ bigint: true });
    if (!same(before, after) || !same(before, await lstat(file, { bigint: true })) || await realpath(file) !== real) throw new Error('Artifact changed while hashing');
    const digests = Object.fromEntries(Object.entries(hashers).map(([a,h]) => [a, h.digest().toString('base64')]));
    return { sizeBytes, digests, sha256: Buffer.from(digests.sha256, 'base64').toString('hex') };
  } finally { await handle.close(); }
}
export async function verifyCrossManagerArtifacts(directory, options = {}) {
  const root = await realpath(path.resolve(directory));
  const lockfile = options.lockfile ?? 'pnpm-lock.yaml';
  const manager = path.basename(lockfile) === 'pnpm-lock.yaml' ? 'pnpm' : path.basename(lockfile) === 'yarn.lock' ? 'yarn-classic' : null;
  if (!manager) throw new Error('Select pnpm-lock.yaml or yarn.lock');
  const lockPath = path.resolve(root, lockfile);
  if (!inside(root, lockPath) || !inside(root, await realpath(lockPath))) throw new Error('Lockfile must remain inside project root');
  const stat = await lstat(lockPath, { bigint: true });
  if (stat.isSymbolicLink() || !stat.isFile()) throw new Error('Lockfile must be a regular non-symlink file');
  const handle = await open(lockPath, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  let bytes;
  try {
    const before = await handle.stat({ bigint: true });
    if (before.ino !== stat.ino || before.dev !== stat.dev) throw new Error('Lockfile identity changed');
    bytes = await handle.readFile();
    const after = await handle.stat({ bigint: true });
    if (before.size !== after.size || before.mtimeNs !== after.mtimeNs) throw new Error('Lockfile changed while reading');
  } finally { await handle.close(); }
  const entries = manager === 'pnpm' ? parsePnpm(bytes.toString('utf8')) : parseYarn(bytes.toString('utf8'));
  const artifacts = [];
  for (const entry of entries) {
    const item = { package: entry.package, resolved: entry.resolved, expectedIntegrity: entry.integrity };
    try {
      const file = localPath(root, entry.resolved);
      item.artifactPath = path.relative(root, file).split(path.sep).join('/');
      const measured = await measure(root, file), parsed = sri(entry.integrity);
      item.sizeBytes = measured.sizeBytes; item.sha256 = measured.sha256;
      item.status = parsed.status === 'ready'
        ? parsed.list.some(x => measured.digests[x.alg] === x.encoded) ? 'verified' : 'mismatch'
        : parsed.status;
    } catch (error) {
      item.status = /escapes|outside|project root/.test(error.message) ? 'unsafe-path'
        : /ENOENT|ENOTDIR/.test(error.code ?? '') ? 'unavailable' : 'verification-error';
      item.error = error.message;
    }
    artifacts.push(item);
  }
  const summary = { localArtifacts: artifacts.length, verified: 0, mismatch: 0, missingIntegrity: 0, malformedIntegrity: 0, unsupportedIntegrity: 0, unavailable: 0, unsafePath: 0, verificationErrors: 0 };
  const fields = { 'missing-integrity':'missingIntegrity', 'malformed-integrity':'malformedIntegrity', 'unsupported-integrity':'unsupportedIntegrity', unavailable:'unavailable', 'unsafe-path':'unsafePath', 'verification-error':'verificationErrors' };
  for (const item of artifacts) {
    if (item.status === 'verified' || item.status === 'mismatch') summary[item.status]++;
    else if (fields[item.status]) summary[fields[item.status]]++;
  }
  const failed = summary.mismatch + summary.missingIntegrity + summary.malformedIntegrity + summary.unsupportedIntegrity + summary.unavailable + summary.unsafePath + summary.verificationErrors;
  const report = { format:'vsa-cross-manager-artifact-integrity/v1', packageManager:manager,
    inputs:{ lockfile:{ path:path.relative(root,lockPath).split(path.sep).join('/'), sha256:createHash('sha256').update(bytes).digest('hex') } },
    summary:{ ...summary, failed, passed:failed === 0, evaluation:artifacts.length ? 'evaluated' : 'no-local-artifacts' }, artifacts };
  const evidence = path.resolve(root,'.vsa'), output = path.resolve(root,options.out ?? '.vsa/cross-manager-artifact-integrity.json');
  if (!inside(evidence,output)) throw new Error('Evidence output must remain inside .vsa/');
  await mkdir(evidence,{recursive:true});
  const evidenceReal = await realpath(evidence), evidenceStat = await lstat(evidence);
  if (evidenceStat.isSymbolicLink() || !evidenceStat.isDirectory() || !inside(root,evidenceReal)) throw new Error('.vsa must be a regular in-project directory');
  await mkdir(path.dirname(output),{recursive:true});
  const outDir = await realpath(path.dirname(output));
  if (outDir !== evidenceReal && !inside(evidenceReal,outDir)) throw new Error('Output directory escapes .vsa/');
  const temp = path.join(outDir,'.cross-artifact-'+randomUUID()+'.tmp');
  const out = await open(temp,constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|(constants.O_NOFOLLOW??0),0o600);
  try { await out.writeFile(JSON.stringify(report,null,2)+'\n'); await out.sync(); } finally { await out.close(); }
  try { await rename(temp,output); } catch (error) { await unlink(temp).catch(()=>{}); throw error; }
  return { report, destination:output };
}
