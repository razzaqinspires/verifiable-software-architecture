import { createHash, randomUUID } from 'node:crypto';
import { constants } from 'node:fs';
import { open, lstat, realpath, mkdir, rename, unlink } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { sha256 } from './core.js';

const REPORT_FORMAT = 'vsa-artifact-integrity-report/v1';
const HASHES = Object.freeze({ sha256: 32, sha384: 48, sha512: 64 });
const STRENGTH = Object.freeze({ sha256: 1, sha384: 2, sha512: 3 });

function inside(parent, candidate) {
  const relative = path.relative(parent, candidate);
  return relative !== '' && relative !== '..' && !relative.startsWith('..' + path.sep) && !path.isAbsolute(relative);
}

function localArtifactPath(root, resolved) {
  if (typeof resolved !== 'string' || !resolved.startsWith('file:')) {
    throw new Error('Package source is not a local file: URL');
  }
  let candidate;
  if (resolved.startsWith('file://')) {
    const url = new URL(resolved);
    if (url.protocol !== 'file:' || url.search || url.hash) throw new Error('Unsupported local file URL');
    candidate = fileURLToPath(url);
  } else {
    const raw = decodeURIComponent(resolved.slice(5));
    if (!raw || raw.includes('\0')) throw new Error('Invalid local file path');
    candidate = path.isAbsolute(raw) ? raw : path.resolve(root, raw);
  }
  const absolute = path.resolve(candidate);
  if (!inside(root, absolute)) throw new Error('Local package artifact must remain inside the project directory');
  return absolute;
}

function parseIntegrity(value) {
  if (typeof value !== 'string' || !value.trim()) return { status: 'missing-integrity', candidates: [] };
  const candidates = [];
  for (const token of value.trim().split(/\\s+/)) {
    const match = /^([A-Za-z0-9]+)-([A-Za-z0-9+/]+={0,2})(?:\\?.*)?$/.exec(token);
    if (!match) return { status: 'malformed-integrity', candidates: [] };
    const [, algorithm, encoded] = match;
    const bytes = Buffer.from(encoded, 'base64');
    if (bytes.toString('base64') !== encoded) return { status: 'malformed-integrity', candidates: [] };
    if (!Object.hasOwn(HASHES, algorithm)) continue;
    if (bytes.length !== HASHES[algorithm]) return { status: 'malformed-integrity', candidates: [] };
    candidates.push({ algorithm, digest: encoded });
  }
  if (!candidates.length) return { status: 'unsupported-integrity', candidates: [] };
  const strongest = Math.max(...candidates.map((item) => STRENGTH[item.algorithm]));
  return { status: 'ready', candidates: candidates.filter((item) => STRENGTH[item.algorithm] === strongest) };
}

function sameFileIdentity(a, b) {
  return a.dev === b.dev && a.ino === b.ino && a.size === b.size &&
    a.mtimeNs === b.mtimeNs && a.ctimeNs === b.ctimeNs;
}

async function hashArtifact(root, artifactPath) {
  const realRoot = await realpath(root);
  const realBefore = await realpath(artifactPath);
  if (!inside(realRoot, realBefore)) throw new Error('Resolved artifact path escapes the project directory');
  const linkBefore = await lstat(artifactPath, { bigint: true });
  if (linkBefore.isSymbolicLink() || !linkBefore.isFile()) throw new Error('Artifact must be a regular non-symlink file');

  const flags = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0);
  const handle = await open(artifactPath, flags);
  try {
    const before = await handle.stat({ bigint: true });
    if (!before.isFile() || !sameFileIdentity(before, linkBefore)) throw new Error('Artifact identity changed before hashing');
    const hashers = Object.fromEntries(Object.keys(HASHES).map((algorithm) => [algorithm, createHash(algorithm)]));
    const buffer = Buffer.allocUnsafe(64 * 1024);
    let sizeBytes = 0;
    while (true) {
      const { bytesRead } = await handle.read(buffer, 0, buffer.length, null);
      if (bytesRead === 0) break;
      sizeBytes += bytesRead;
      for (const hasher of Object.values(hashers)) hasher.update(buffer.subarray(0, bytesRead));
    }
    const after = await handle.stat({ bigint: true });
    const linkAfter = await lstat(artifactPath, { bigint: true });
    const realAfter = await realpath(artifactPath);
    if (!sameFileIdentity(before, after) || !sameFileIdentity(before, linkAfter) ||
        linkAfter.isSymbolicLink() || realAfter !== realBefore) {
      throw new Error('Artifact changed while it was being hashed');
    }
    const digestBytes = Object.fromEntries(Object.entries(hashers).map(([algorithm, hasher]) => [algorithm, hasher.digest()]));
    return {
      sizeBytes,
      digests: Object.fromEntries(Object.entries(digestBytes).map(([algorithm, digest]) => [algorithm, digest.toString('base64')])),
      sha256: digestBytes.sha256.toString('hex'),
    };
  } finally {
    await handle.close();
  }
}

function verifySRI(parsed, digests) {
  if (parsed.status !== 'ready') return parsed.status;
  return parsed.candidates.some((candidate) => digests[candidate.algorithm] === candidate.digest)
    ? 'verified' : 'mismatch';
}

export async function verifyLocalPackageArtifacts(directory, options = {}) {
  const root = await realpath(path.resolve(directory));
  const lockfile = options.lockfile ?? 'package-lock.json';
  const lockPath = path.resolve(root, lockfile);
  if (!inside(root, lockPath)) throw new Error('Lockfile must remain inside the project directory');
  const lockRealPath = await realpath(lockPath);
  if (!inside(root, lockRealPath)) throw new Error('Lockfile path escapes the project directory');
  const lockInfo = await lstat(lockPath, { bigint: true });
  if (lockInfo.isSymbolicLink() || !lockInfo.isFile()) throw new Error('Lockfile must be a regular non-symlink file');
  const lockHandle = await open(lockPath, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  let lockBytes;
  try {
    const opened = await lockHandle.stat({ bigint: true });
    if (!opened.isFile() || !sameFileIdentity(opened, lockInfo)) throw new Error('Lockfile identity changed before reading');
    lockBytes = await lockHandle.readFile();
    const after = await lockHandle.stat({ bigint: true });
    if (!sameFileIdentity(opened, after)) throw new Error('Lockfile changed while being read');
  } finally {
    await lockHandle.close();
  }
  let lock;
  try { lock = JSON.parse(lockBytes.toString('utf8')); }
  catch (error) { throw new Error('Invalid package-lock JSON: ' + error.message); }
  if (!lock || ![2, 3].includes(lock.lockfileVersion) || !lock.packages ||
      typeof lock.packages !== 'object' || Array.isArray(lock.packages)) {
    throw new Error('A valid npm package-lock v2/v3 packages object is required');
  }

  const artifacts = [];
  for (const [lockPathKey, item] of Object.entries(lock.packages).sort(([a], [b]) => a.localeCompare(b))) {
    if (!lockPathKey || !lockPathKey.includes('node_modules/') || !item || typeof item !== 'object' || item.link === true) continue;
    if (typeof item.resolved !== 'string' || !item.resolved.startsWith('file:')) continue;
    const name = typeof item.name === 'string' ? item.name : lockPathKey.slice(lockPathKey.lastIndexOf('node_modules/') + 13);
    const record = {
      package: name,
      version: typeof item.version === 'string' ? item.version : null,
      lockPath: lockPathKey,
      resolved: item.resolved,
      expectedIntegrity: typeof item.integrity === 'string' ? item.integrity : null,
    };
    try {
      const artifactPath = localArtifactPath(root, item.resolved);
      record.artifactPath = path.relative(root, artifactPath).split(path.sep).join('/');
      const parsed = parseIntegrity(item.integrity);
      const measured = await hashArtifact(root, artifactPath);
      record.sizeBytes = measured.sizeBytes;
      record.sha256 = measured.sha256;
      record.status = verifySRI(parsed, measured.digests);
      if (record.status === 'missing-integrity' || record.status === 'malformed-integrity' ||
          record.status === 'unsupported-integrity') {
        record.integrityStatus = record.status;
      }
    } catch (error) {
      record.status = /escapes|inside the project|path escapes/.test(error.message) ? 'unsafe-path'
        : /ENOENT|ENOTDIR/.test(error.code ?? '') ? 'unavailable' : 'verification-error';
      record.error = error.message;
    }
    artifacts.push(record);
  }

  const counts = { localArtifacts: artifacts.length, verified: 0, mismatch: 0, missingIntegrity: 0,
    malformedIntegrity: 0, unsupportedIntegrity: 0, unavailable: 0, unsafePath: 0, verificationErrors: 0 };
  const statusMap = {
    'missing-integrity': 'missingIntegrity',
    'malformed-integrity': 'malformedIntegrity',
    'unsupported-integrity': 'unsupportedIntegrity',
    unavailable: 'unavailable',
    'unsafe-path': 'unsafePath',
    'verification-error': 'verificationErrors',
  };
  for (const artifact of artifacts) {
    if (artifact.status === 'verified' || artifact.status === 'mismatch') counts[artifact.status] += 1;
    else if (statusMap[artifact.status]) counts[statusMap[artifact.status]] += 1;
  }
  const failed = counts.mismatch + counts.missingIntegrity + counts.malformedIntegrity +
    counts.unsupportedIntegrity + counts.unavailable + counts.unsafePath + counts.verificationErrors;
  const report = {
    format: REPORT_FORMAT,
    inputs: { lockfile: { path: path.relative(root, lockPath).split(path.sep).join('/'), sha256: sha256(lockBytes), lockfileVersion: lock.lockfileVersion } },
    summary: { ...counts, failed, passed: failed === 0, evaluation: artifacts.length ? 'evaluated' : 'no-local-artifacts' },
    artifacts,
  };
  const output = path.resolve(root, options.out ?? '.vsa/artifact-integrity.json');
  const evidenceRoot = path.resolve(root, '.vsa');
  if (!inside(evidenceRoot, output)) throw new Error('Artifact integrity report output must remain inside .vsa/');
  await mkdir(evidenceRoot, { recursive: true });
  const evidenceInfo = await lstat(evidenceRoot);
  if (evidenceInfo.isSymbolicLink() || !evidenceInfo.isDirectory()) throw new Error('.vsa must be a regular directory, not a symlink');
  const realEvidenceRoot = await realpath(evidenceRoot);
  if (!inside(root, realEvidenceRoot)) throw new Error('.vsa evidence directory escapes the project root');
  await mkdir(path.dirname(output), { recursive: true });
  const realOutputDirectory = await realpath(path.dirname(output));
  if (realOutputDirectory !== realEvidenceRoot && !inside(realEvidenceRoot, realOutputDirectory)) {
    throw new Error('Artifact integrity output directory escapes .vsa/');
  }
  const temporary = path.join(realOutputDirectory, '.artifact-integrity-' + randomUUID() + '.tmp');
  const handle = await open(temporary, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0), 0o600);
  try {
    await handle.writeFile(JSON.stringify(report, null, 2) + '\n');
    await handle.sync();
  } finally {
    await handle.close();
  }
  try {
    await rename(temporary, output);
  } catch (error) {
    await unlink(temporary).catch(() => {});
    throw error;
  }
  return { report, destination: output };
}
