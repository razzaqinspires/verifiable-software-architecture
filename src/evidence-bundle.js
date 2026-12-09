import { createHash, randomUUID } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, mkdir, open, realpath, rename, unlink } from 'node:fs/promises';
import path from 'node:path';

export const EVIDENCE_BUNDLE_FORMAT = 'vsa-evidence-bundle/v1';
export const EVIDENCE_HASH_SPEC = 'vsa-evidence-sha256/v1';

const HEX_256 = /^[a-f0-9]{64}$/;
const SUPPORTED_FORMATS = new Set([
  'vsa-attestation/v1',
  'vsa-attestation/v2',
  'vsa-build-provenance/v1',
  'vsa-build-comparison/v1',
  'vsa-architecture-report/v1',
  'vsa-security-report/v1',
  'vsa-signed-security-report/v1',
  'vsa-dependency-intelligence-report/v1',
  'vsa-artifact-integrity-report/v1',
  'vsa-cross-manager-artifact-integrity/v1',
  'vsa-archive-audit/v1',
]);
const compareUtf8 = (a, b) => Buffer.compare(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

function exactKeys(value, expected, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error(label + ' must be an object');
  const actual = Object.keys(value).sort();
  const wanted = expected.slice().sort();
  if (actual.length !== wanted.length || actual.some((key, index) => key !== wanted[index])) {
    throw new Error(label + ' has missing or unsupported fields');
  }
}

function safeRelative(value, label) {
  if (typeof value !== 'string' || !value.startsWith('.vsa/') || value.includes('\\') || value.includes('\0') || value.startsWith('/')) {
    throw new Error(label + ' must be a relative path inside .vsa/');
  }
  const parts = value.split('/');
  if (parts.some((part) => !part || part === '.' || part === '..')) throw new Error(label + ' contains an invalid path segment');
  return value;
}

function inside(parent, target) {
  const relative = path.relative(parent, target);
  return relative !== '' && relative !== '..' && !relative.startsWith('..' + path.sep) && !path.isAbsolute(relative);
}

async function evidenceRootFor(root) {
  const directory = path.join(root, '.vsa');
  const directoryInfo = await lstat(directory);
  if (directoryInfo.isSymbolicLink() || !directoryInfo.isDirectory()) throw new Error('.vsa must be a regular directory, not a symlink');
  const realEvidenceRoot = await realpath(directory);
  if (!inside(root, realEvidenceRoot)) throw new Error('.vsa evidence directory resolves outside project root');
  return realEvidenceRoot;
}

async function readEvidenceFile(root, relative, label) {
  const normalized = safeRelative(relative, label);
  const file = path.resolve(root, ...normalized.split('/'));
  if (!inside(root, file)) throw new Error(label + ' escapes project root');
  const evidenceRoot = await evidenceRootFor(root);
  const resolved = await realpath(file);
  if (!inside(evidenceRoot, resolved)) throw new Error(label + ' resolves outside .vsa evidence directory');
  const beforePath = await lstat(file, { bigint: true });
  if (beforePath.isSymbolicLink() || !beforePath.isFile()) throw new Error(label + ' must be a regular non-symlink file');
  const handle = await open(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  try {
    const before = await handle.stat({ bigint: true });
    const same = (a, b) => a.dev === b.dev && a.ino === b.ino && a.size === b.size &&
      a.mtimeNs === b.mtimeNs && a.ctimeNs === b.ctimeNs;
    if (!same(before, beforePath)) throw new Error(label + ' identity changed before reading');
    const bytes = await handle.readFile();
    const after = await handle.stat({ bigint: true });
    if (!same(before, after) || !same(before, await lstat(file, { bigint: true })) || await realpath(file) !== resolved) {
      throw new Error(label + ' changed while reading');
    }
    return { bytes, relative: normalized };
  } finally {
    await handle.close();
  }
}

async function atomicWriteEvidence(root, relative, bytes) {
  const normalized = safeRelative(relative, 'Bundle output');
  const output = path.resolve(root, ...normalized.split('/'));
  const parent = path.dirname(output);
  await mkdir(parent, { recursive: true });
  const evidenceRoot = await evidenceRootFor(root);
  const realParent = await realpath(parent);
  if (realParent !== evidenceRoot && !inside(evidenceRoot, realParent)) throw new Error('Bundle output directory escapes .vsa');
  const temporary = path.join(realParent, '.vsa-evidence-' + randomUUID() + '.tmp');
  const handle = await open(temporary, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0), 0o600);
  try {
    await handle.writeFile(bytes);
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
  return output;
}

function parseEvidence(bytes, label) {
  let value;
  try {
    value = JSON.parse(bytes.toString('utf8'));
  } catch (error) {
    throw new Error(label + ' is not valid JSON: ' + error.message);
  }
  if (!value || typeof value !== 'object' || Array.isArray(value) || typeof value.format !== 'string') {
    throw new Error(label + ' must be a JSON object with a format field');
  }
  if (!SUPPORTED_FORMATS.has(value.format)) throw new Error(label + ' uses an unsupported evidence format: ' + value.format);
  return value;
}

export async function createEvidenceBundle(directory, evidencePaths, options = {}) {
  const root = await realpath(path.resolve(directory));
  if (!Array.isArray(evidencePaths) || evidencePaths.length === 0) throw new Error('At least one --evidence path is required');
  const outputPath = safeRelative(options.out ?? '.vsa/evidence-bundle.json', 'Bundle output');
  const unique = new Set();
  const entries = [];
  for (const value of evidencePaths) {
    const relative = safeRelative(value, 'Evidence path');
    if (relative === outputPath) throw new Error('Bundle cannot include its own output file');
    if (unique.has(relative)) throw new Error('Duplicate evidence path: ' + relative);
    unique.add(relative);
    const { bytes } = await readEvidenceFile(root, relative, 'Evidence file ' + relative);
    const evidence = parseEvidence(bytes, 'Evidence file ' + relative);
    entries.push({ path: relative, format: evidence.format, size: bytes.length, sha256: sha256(bytes) });
  }
  entries.sort((a, b) => compareUtf8(a.path, b.path));
  const bundle = {
    format: EVIDENCE_BUNDLE_FORMAT,
    hashSpec: EVIDENCE_HASH_SPEC,
    entries,
  };
  const destination = await atomicWriteEvidence(root, outputPath, Buffer.from(JSON.stringify(bundle, null, 2) + '\n', 'utf8'));
  return { bundle, destination };
}

function validateBundle(bundle, bundlePath) {
  exactKeys(bundle, ['format', 'hashSpec', 'entries'], 'Evidence bundle');
  if (bundle.format !== EVIDENCE_BUNDLE_FORMAT || bundle.hashSpec !== EVIDENCE_HASH_SPEC) {
    throw new Error('Unsupported evidence bundle format or hash specification');
  }
  if (!Array.isArray(bundle.entries) || bundle.entries.length === 0) throw new Error('Evidence bundle entries must be a non-empty array');
  let previous = '';
  const seen = new Set();
  for (let index = 0; index < bundle.entries.length; index += 1) {
    const entry = bundle.entries[index];
    exactKeys(entry, ['path', 'format', 'size', 'sha256'], 'Evidence bundle entry ' + index);
    safeRelative(entry.path, 'Evidence bundle entry path');
    if (entry.path === bundlePath) throw new Error('Evidence bundle cannot include itself');
    if (seen.has(entry.path)) throw new Error('Evidence bundle contains duplicate paths');
    seen.add(entry.path);
    if (index > 0 && compareUtf8(previous, entry.path) >= 0) throw new Error('Evidence bundle entries must be strictly sorted by UTF-8 path bytes');
    previous = entry.path;
    if (!SUPPORTED_FORMATS.has(entry.format)) throw new Error('Unsupported evidence format in bundle: ' + entry.format);
    if (!Number.isSafeInteger(entry.size) || entry.size < 0) throw new Error('Evidence bundle entry size is invalid');
    if (typeof entry.sha256 !== 'string' || !HEX_256.test(entry.sha256)) throw new Error('Evidence bundle entry digest is invalid');
  }
}

export async function verifyEvidenceBundle(directory, options = {}) {
  const root = await realpath(path.resolve(directory));
  const bundlePath = safeRelative(options.bundle ?? '.vsa/evidence-bundle.json', 'Bundle path');
  const { bytes } = await readEvidenceFile(root, bundlePath, 'Evidence bundle');
  let bundle;
  try {
    bundle = JSON.parse(bytes.toString('utf8'));
  } catch (error) {
    throw new Error('Evidence bundle is not valid JSON: ' + error.message);
  }
  validateBundle(bundle, bundlePath);
  const results = [];
  for (const entry of bundle.entries) {
    try {
      const current = await readEvidenceFile(root, entry.path, 'Evidence file ' + entry.path);
      const parsed = parseEvidence(current.bytes, 'Evidence file ' + entry.path);
      const actual = { size: current.bytes.length, sha256: sha256(current.bytes), format: parsed.format };
      const valid = actual.size === entry.size && actual.sha256 === entry.sha256 && actual.format === entry.format;
      results.push({ path: entry.path, status: valid ? 'verified' : 'mismatch', expected: entry, actual });
    } catch (error) {
      results.push({ path: entry.path, status: error.code === 'ENOENT' ? 'missing' : 'error', error: error.message });
    }
  }
  const summary = {
    entries: results.length,
    verified: results.filter((item) => item.status === 'verified').length,
    mismatch: results.filter((item) => item.status === 'mismatch').length,
    missing: results.filter((item) => item.status === 'missing').length,
    errors: results.filter((item) => item.status === 'error').length,
    passed: results.every((item) => item.status === 'verified'),
  };
  return { valid: summary.passed, summary, entries: results, bundlePath };
}
