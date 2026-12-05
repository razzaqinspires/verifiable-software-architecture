import {
  createHash, createPrivateKey, createPublicKey, generateKeyPairSync,
  sign as cryptoSign, verify as cryptoVerify,
} from 'node:crypto';
import { lstat, mkdir, readFile, readdir, rename, writeFile } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import path from 'node:path';

export const LEGACY_FORMAT = 'vsa-attestation/v1';
export const FORMAT = 'vsa-attestation/v2';
export const SIGNED_FORMAT = 'vsa-signed-attestation/v1';
export const TREE_HASH_SPEC = 'vsa-tree-sha256/v1';
export const SIGNATURE_SPEC = 'vsa-ed25519-signature/v1';

const EXCLUDED = new Set(['.git', 'node_modules', '.vsa']);
const TREE_DOMAIN = Buffer.from('VSA-TREE-SHA256-V1\0', 'utf8');
const SIGNATURE_DOMAIN = Buffer.from('VSA-ED25519-SIGNATURE-V1\0', 'utf8');
const HEX_256 = /^[a-f0-9]{64}$/;
const BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

export const sha256 = (data) => createHash('sha256').update(data).digest('hex');
const compareUtf8 = (a, b) => Buffer.compare(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));

function uint64(value) {
  if (!Number.isSafeInteger(value) || value < 0) throw new Error(`Invalid non-negative integer: ${value}`);
  const out = Buffer.alloc(8);
  out.writeBigUInt64BE(BigInt(value));
  return out;
}

function rootDigestV2(entries) {
  const hash = createHash('sha256');
  hash.update(TREE_DOMAIN);
  hash.update(uint64(entries.length));
  for (const entry of entries) {
    const filePath = Buffer.from(entry.path, 'utf8');
    hash.update(uint64(filePath.length));
    hash.update(filePath);
    hash.update(uint64(entry.size));
    hash.update(Buffer.from(entry.sha256, 'hex'));
  }
  return hash.digest('hex');
}

function rootDigestV1(entries) {
  const canonical = [...entries]
    .sort((a, b) => a.path.localeCompare(b.path, 'en'))
    .map(({ path: filePath, sha256: digest, size }) => `${digest} ${size} ${filePath}\n`)
    .join('');
  return sha256(canonical);
}

async function collectFiles(root, relative = '') {
  const directory = relative ? path.join(root, ...relative.split('/')) : root;
  const entries = await readdir(directory, { withFileTypes: true });
  entries.sort((a, b) => compareUtf8(a.name, b.name));
  const files = [];
  for (const entry of entries) {
    if (!relative && EXCLUDED.has(entry.name)) continue;
    const rel = relative ? `${relative}/${entry.name}` : entry.name;
    const full = path.join(root, ...rel.split('/'));
    const info = await lstat(full);
    if (info.isSymbolicLink()) throw new Error(`Symbolic links are not supported: ${rel}`);
    if (info.isDirectory()) files.push(...await collectFiles(root, rel));
    else if (info.isFile()) files.push(rel);
    else throw new Error(`Unsupported filesystem entry (not a regular file or directory): ${rel}`);
  }
  return files;
}

export async function snapshotDirectory(directory) {
  const root = path.resolve(directory);
  const paths = await collectFiles(root);
  const entries = [];
  for (const filePath of paths) {
    const content = await readFile(path.join(root, ...filePath.split('/')));
    entries.push({ path: filePath, sha256: sha256(content), size: content.byteLength });
  }
  entries.sort((a, b) => compareUtf8(a.path, b.path));
  return { entries, rootDigest: rootDigestV2(entries) };
}

export async function createAttestation(directory, output = '.vsa/attestation.json') {
  const root = path.resolve(directory);
  const snapshot = await snapshotDirectory(root);
  const attestation = {
    format: FORMAT, hashSpec: TREE_HASH_SPEC, algorithm: 'sha256', subject: '.',
    createdAt: new Date().toISOString(), fileCount: snapshot.entries.length,
    rootDigest: snapshot.rootDigest, entries: snapshot.entries,
  };
  const destination = path.resolve(root, output);
  await mkdir(path.dirname(destination), { recursive: true });
  await writeFile(destination, `${JSON.stringify(attestation, null, 2)}\n`, { mode: 0o644 });
  return { attestation, destination };
}

function exactKeys(value, expected, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error(`${label} must be a JSON object`);
  const actual = Object.keys(value).sort();
  const wanted = [...expected].sort();
  if (actual.length !== wanted.length || actual.some((key, index) => key !== wanted[index])) {
    throw new Error(`${label} has missing or unsupported fields`);
  }
}

function validateEntry(entry, index) {
  exactKeys(entry, ['path', 'sha256', 'size'], `entries[${index}]`);
  if (typeof entry.path !== 'string' || entry.path.length === 0 || entry.path.startsWith('/')) {
    throw new Error(`entries[${index}].path is not a normalized relative POSIX path`);
  }
  const segments = entry.path.split('/');
  if (segments.some((segment) => segment === '' || segment === '.' || segment === '..')) {
    throw new Error(`entries[${index}].path contains an invalid path segment`);
  }
  if (EXCLUDED.has(segments[0])) throw new Error(`entries[${index}] references an excluded path`);
  if (typeof entry.sha256 !== 'string' || !HEX_256.test(entry.sha256)) {
    throw new Error(`entries[${index}].sha256 must be a lowercase SHA-256 hex digest`);
  }
  if (!Number.isSafeInteger(entry.size) || entry.size < 0) {
    throw new Error(`entries[${index}].size must be a non-negative safe integer`);
  }
}

function validateAttestation(attestation, { allowLegacy = true } = {}) {
  if (!attestation || typeof attestation !== 'object' || Array.isArray(attestation)) throw new Error('Attestation must be a JSON object');
  if (attestation.format === FORMAT) {
    exactKeys(attestation, ['format', 'hashSpec', 'algorithm', 'subject', 'createdAt', 'fileCount', 'rootDigest', 'entries'], 'attestation');
    if (attestation.hashSpec !== TREE_HASH_SPEC || attestation.algorithm !== 'sha256' || attestation.subject !== '.') {
      throw new Error('Unsupported attestation hash specification, algorithm, or subject');
    }
  } else if (allowLegacy && attestation.format === LEGACY_FORMAT) {
    exactKeys(attestation, ['format', 'algorithm', 'subject', 'createdAt', 'fileCount', 'rootDigest', 'entries'], 'legacy attestation');
    if (attestation.algorithm !== 'sha256' || attestation.subject !== '.') throw new Error('Unsupported legacy attestation algorithm or subject');
  } else throw new Error('Unsupported attestation format');

  if (typeof attestation.createdAt !== 'string' || !Number.isFinite(Date.parse(attestation.createdAt))) {
    throw new Error('Attestation createdAt must be a valid date string');
  }
  if (!Number.isSafeInteger(attestation.fileCount) || attestation.fileCount < 0) throw new Error('Attestation fileCount must be a non-negative safe integer');
  if (typeof attestation.rootDigest !== 'string' || !HEX_256.test(attestation.rootDigest)) throw new Error('Attestation rootDigest must be a lowercase SHA-256 hex digest');
  if (!Array.isArray(attestation.entries) || attestation.entries.length !== attestation.fileCount) throw new Error('Attestation entries length does not match fileCount');

  let previous;
  const seen = new Set();
  for (let index = 0; index < attestation.entries.length; index += 1) {
    const entry = attestation.entries[index];
    validateEntry(entry, index);
    if (seen.has(entry.path)) throw new Error(`Duplicate attestation path: ${entry.path}`);
    seen.add(entry.path);
    if (previous !== undefined) {
      const compare = attestation.format === FORMAT ? compareUtf8(previous, entry.path) : previous.localeCompare(entry.path, 'en');
      if (compare >= 0) throw new Error('Attestation entries must be strictly sorted by path');
    }
    previous = entry.path;
  }
  const calculated = attestation.format === FORMAT ? rootDigestV2(attestation.entries) : rootDigestV1(attestation.entries);
  if (calculated !== attestation.rootDigest) throw new Error('Attestation rootDigest does not match its entries');
  return attestation;
}

async function readJson(filePath, label) {
  try { return JSON.parse(await readFile(filePath, 'utf8')); }
  catch (error) {
    if (error instanceof SyntaxError) throw new Error(`${label} is not valid JSON: ${error.message}`);
    throw error;
  }
}

export async function verifyAttestation(directory, attestationPath = '.vsa/attestation.json') {
  const root = path.resolve(directory);
  const attestation = validateAttestation(await readJson(path.resolve(root, attestationPath), 'Attestation'));
  const current = await snapshotDirectory(root);
  const currentRoot = attestation.format === FORMAT ? current.rootDigest : rootDigestV1(current.entries);
  const expected = new Map(attestation.entries.map((entry) => [entry.path, entry]));
  const actual = new Map(current.entries.map((entry) => [entry.path, entry]));
  const changed = [], missing = [], added = [];
  for (const [filePath, oldEntry] of expected) {
    const newEntry = actual.get(filePath);
    if (!newEntry) missing.push(filePath);
    else if (newEntry.sha256 !== oldEntry.sha256 || newEntry.size !== oldEntry.size) changed.push(filePath);
  }
  for (const filePath of actual.keys()) if (!expected.has(filePath)) added.push(filePath);
  const valid = attestation.rootDigest === currentRoot && attestation.fileCount === current.entries.length
    && changed.length === 0 && missing.length === 0 && added.length === 0;
  return { valid, format: attestation.format, expectedRootDigest: attestation.rootDigest, actualRootDigest: currentRoot, changed, missing, added };
}

export function canonicalJson(value) {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return JSON.stringify(value);
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error('Canonical JSON does not allow non-finite numbers');
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  if (typeof value === 'object') {
    const prototype = Object.getPrototypeOf(value);
    if (prototype !== Object.prototype && prototype !== null) throw new Error('Canonical JSON only accepts plain objects');
    const keys = Object.keys(value).sort();
    return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(',')}}`;
  }
  throw new Error(`Canonical JSON cannot encode values of type ${typeof value}`);
}

function signingBytes(payload) {
  return Buffer.concat([SIGNATURE_DOMAIN, Buffer.from(canonicalJson(payload), 'utf8')]);
}

function keyFingerprint(publicKey) {
  if (publicKey.asymmetricKeyType !== 'ed25519') throw new Error('Key must be Ed25519');
  return sha256(publicKey.export({ type: 'spki', format: 'der' }));
}

async function assertDoesNotExist(filePath) {
  try {
    await lstat(filePath);
    throw new Error(`Refusing to overwrite existing key file: ${filePath}`);
  } catch (error) { if (error.code !== 'ENOENT') throw error; }
}

export async function generateSigningKeyPair(outputDirectory) {
  const directory = path.resolve(outputDirectory);
  await mkdir(directory, { recursive: true, mode: 0o700 });
  const privateKeyPath = path.join(directory, 'ed25519-private.pem');
  const publicKeyPath = path.join(directory, 'ed25519-public.pem');
  await assertDoesNotExist(privateKeyPath);
  await assertDoesNotExist(publicKeyPath);
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const privatePem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const publicPem = publicKey.export({ type: 'spki', format: 'pem' });
  await writeFile(privateKeyPath, privatePem, { flag: 'wx', mode: 0o600 });
  try { await writeFile(publicKeyPath, publicPem, { flag: 'wx', mode: 0o644 }); }
  catch (error) {
    const { unlink } = await import('node:fs/promises');
    await unlink(privateKeyPath).catch(() => {});
    throw error;
  }
  return { privateKeyPath, publicKeyPath, keyId: keyFingerprint(publicKey) };
}

export async function signAttestation(directory, privateKeyPath, options = {}) {
  const root = path.resolve(directory);
  const input = path.resolve(root, options.attestationPath ?? '.vsa/attestation.json');
  const output = path.resolve(root, options.outputPath ?? '.vsa/signed-attestation.json');
  const payload = validateAttestation(await readJson(input, 'Attestation'), { allowLegacy: false });
  const current = await snapshotDirectory(root);
  const sourceMatches = payload.rootDigest === current.rootDigest
    && payload.fileCount === current.entries.length
    && payload.entries.length === current.entries.length
    && payload.entries.every((entry, index) => {
      const measured = current.entries[index];
      return measured && measured.path === entry.path && measured.sha256 === entry.sha256 && measured.size === entry.size;
    });
  if (!sourceMatches) throw new Error('Source tree does not match the attestation; run attest again before signing');
  const privateKey = createPrivateKey(await readFile(path.resolve(privateKeyPath)));
  if (privateKey.asymmetricKeyType !== 'ed25519') throw new Error('Signing key must be Ed25519');
  const publicKey = createPublicKey(privateKey);
  const keyId = keyFingerprint(publicKey);
  const signature = cryptoSign(null, signingBytes(payload), privateKey);
  const envelope = {
    format: SIGNED_FORMAT, signatureSpec: SIGNATURE_SPEC, payload,
    signature: { algorithm: 'Ed25519', keyId, encoding: 'base64', value: signature.toString('base64') },
  };
  await mkdir(path.dirname(output), { recursive: true });
  await writeFile(output, `${JSON.stringify(envelope, null, 2)}\n`, { mode: 0o644 });
  return { envelope, destination: output, keyId };
}

export async function verifySignedAttestation(directory, trustedPublicKeyPath, options = {}) {
  const root = path.resolve(directory);
  const envelopePath = path.resolve(root, options.attestationPath ?? '.vsa/signed-attestation.json');
  const envelope = await readJson(envelopePath, 'Signed attestation');
  exactKeys(envelope, ['format', 'signatureSpec', 'payload', 'signature'], 'signed attestation');
  if (envelope.format !== SIGNED_FORMAT || envelope.signatureSpec !== SIGNATURE_SPEC) throw new Error('Unsupported signed-attestation format or signature specification');
  const payload = validateAttestation(envelope.payload, { allowLegacy: false });
  exactKeys(envelope.signature, ['algorithm', 'keyId', 'encoding', 'value'], 'signature');
  if (envelope.signature.algorithm !== 'Ed25519' || envelope.signature.encoding !== 'base64') throw new Error('Unsupported signature algorithm or encoding');
  if (typeof envelope.signature.keyId !== 'string' || !HEX_256.test(envelope.signature.keyId)) throw new Error('Signature keyId must be a lowercase SHA-256 fingerprint');
  if (typeof envelope.signature.value !== 'string' || !BASE64.test(envelope.signature.value)) throw new Error('Signature value is not canonical base64');
  const signatureBytes = Buffer.from(envelope.signature.value, 'base64');
  if (signatureBytes.length !== 64 || signatureBytes.toString('base64') !== envelope.signature.value) throw new Error('Ed25519 signature must be exactly 64 bytes encoded as canonical base64');

  let trustedPublicKey;
  if (options.trustStorePath) {
    const store = validateTrustStore(await readJson(path.resolve(root, options.trustStorePath), 'Trust store'));
    const selectedId = options.keyId ?? envelope.signature.keyId;
    const entry = store.entries.find((item) => item.keyId === selectedId);
    if (!entry) throw new Error(`Key is not registered in trust store: ${selectedId}`);
    if (entry.status !== 'active') throw new Error(`Trusted key is revoked: ${selectedId}`);
    if (selectedId !== envelope.signature.keyId) throw new Error('Selected trust-store key does not match signed envelope keyId');
    trustedPublicKey = createPublicKey(entry.publicKeyPem);
  } else if (trustedPublicKeyPath) {
    trustedPublicKey = createPublicKey(await readFile(path.resolve(trustedPublicKeyPath)));
  } else throw new Error('Verification requires a trusted key or trust store');
  const trustedKeyId = keyFingerprint(trustedPublicKey);
  if (trustedKeyId !== envelope.signature.keyId) throw new Error(`Untrusted signing key: expected fingerprint ${envelope.signature.keyId}, received ${trustedKeyId}`);
  const signatureValid = cryptoVerify(null, signingBytes(payload), trustedPublicKey, signatureBytes);
  if (!signatureValid) throw new Error('Ed25519 signature verification failed');

  const content = await snapshotDirectory(root);
  const contentValid = payload.rootDigest === content.rootDigest && payload.fileCount === content.entries.length
    && payload.entries.length === content.entries.length
    && payload.entries.every((entry, index) => {
      const current = content.entries[index];
      return current && current.path === entry.path && current.sha256 === entry.sha256 && current.size === entry.size;
    });
  return {
    valid: signatureValid && contentValid, signatureValid, contentValid, keyId: trustedKeyId,
    expectedRootDigest: payload.rootDigest, actualRootDigest: content.rootDigest,
    changed: content.entries.filter((current) => {
      const expected = payload.entries.find((entry) => entry.path === current.path);
      return expected && (expected.sha256 !== current.sha256 || expected.size !== current.size);
    }).map((entry) => entry.path),
    missing: payload.entries.filter((expected) => !content.entries.some((entry) => entry.path === expected.path)).map((entry) => entry.path),
    added: content.entries.filter((current) => !payload.entries.some((entry) => entry.path === current.path)).map((entry) => entry.path),
  };
}

export const TRUST_STORE_FORMAT = 'vsa-trust-store/v1';
function validateTrustStore(store) {
  exactKeys(store, ['format', 'version', 'entries'], 'trust store');
  if (store.format !== TRUST_STORE_FORMAT || store.version !== 1 || !Array.isArray(store.entries)) throw new Error('Unsupported trust-store format or version');
  const seen = new Set();
  for (const entry of store.entries) {
    exactKeys(entry, ['keyId', 'label', 'status', 'addedAt', 'revokedAt', 'publicKeyPem'], 'trust-store entry');
    if (typeof entry.label !== 'string' || !entry.label.trim() || entry.label.length > 120 || /[\r\n\0]/.test(entry.label)) throw new Error('Invalid trust-store label');
    if (!['active', 'revoked'].includes(entry.status)) throw new Error('Invalid trust-store status');
    if (typeof entry.addedAt !== 'string' || !Number.isFinite(Date.parse(entry.addedAt))) throw new Error('Invalid trust-store addedAt');
    if (entry.revokedAt !== null && (typeof entry.revokedAt !== 'string' || !Number.isFinite(Date.parse(entry.revokedAt)))) throw new Error('Invalid trust-store revokedAt');
    if ((entry.status === 'active') !== (entry.revokedAt === null)) throw new Error('Inconsistent trust-store revocation fields');
    const key = createPublicKey(entry.publicKeyPem);
    if (keyFingerprint(key) !== entry.keyId) throw new Error('Trust-store public-key fingerprint mismatch');
    if (seen.has(entry.keyId)) throw new Error('Duplicate trust-store key');
    seen.add(entry.keyId);
  }
  return store;
}
async function writeTrustStore(filePath, store) {
  const target = path.resolve(filePath);
  await mkdir(path.dirname(target), { recursive: true });
  const temp = `${target}.${randomUUID()}.tmp`;
  await writeFile(temp, `${JSON.stringify(store, null, 2)}\n`, { flag: 'wx', mode: 0o600 });
  try { await rename(temp, target); } catch (error) { const { unlink } = await import('node:fs/promises'); await unlink(temp).catch(() => {}); throw error; }
}
async function readTrustStore(filePath) {
  try { return validateTrustStore(await readJson(path.resolve(filePath), 'Trust store')); }
  catch (error) { if (error.code === 'ENOENT') return { format: TRUST_STORE_FORMAT, version: 1, entries: [] }; throw error; }
}
export async function addTrustedKey(publicKeyPath, storePath, label) {
  if (typeof label !== 'string' || !label.trim() || label.length > 120) throw new Error('A trust key label of 1-120 characters is required');
  const publicKey = createPublicKey(await readFile(path.resolve(publicKeyPath)));
  const keyId = keyFingerprint(publicKey);
  const store = await readTrustStore(storePath);
  if (store.entries.some((entry) => entry.keyId === keyId)) throw new Error(`Key already exists: ${keyId}`);
  store.entries.push({ keyId, label: label.trim(), status: 'active', addedAt: new Date().toISOString(), revokedAt: null, publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString() });
  store.entries.sort((a, b) => a.keyId.localeCompare(b.keyId, 'en'));
  await writeTrustStore(storePath, store);
  return { keyId, label: label.trim() };
}
export async function listTrustedKeys(storePath) {
  const store = validateTrustStore(await readJson(path.resolve(storePath), 'Trust store'));
  return store.entries.map(({ keyId, label, status, addedAt, revokedAt }) => ({ keyId, label, status, addedAt, revokedAt }));
}
export async function revokeTrustedKey(storePath, keyId) {
  const store = validateTrustStore(await readJson(path.resolve(storePath), 'Trust store'));
  const entry = store.entries.find((item) => item.keyId === keyId);
  if (!entry) throw new Error(`Key not found: ${keyId}`);
  if (entry.status === 'revoked') throw new Error(`Key already revoked: ${keyId}`);
  entry.status = 'revoked'; entry.revokedAt = new Date().toISOString();
  await writeTrustStore(storePath, store);
  return { keyId, status: entry.status, revokedAt: entry.revokedAt };
}