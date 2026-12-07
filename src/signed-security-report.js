import { createHash, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, realpath, mkdir, open, rename, unlink } from 'node:fs/promises';
import path from 'node:path';
import { canonicalJson } from './core.js';

export const SIGNED_SECURITY_FORMAT = 'vsa-signed-security-report/v1';
const REPORT_FORMAT = 'vsa-security-report/v1';
const DOMAIN = Buffer.from('VSA-ED25519-SECURITY-REPORT-V1\0', 'utf8');
const HEX = /^[a-f0-9]{64}$/;
const BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const hash = (bytes) => createHash('sha256').update(bytes).digest('hex');
const fingerprint = (key) => hash(key.export({ type: 'spki', format: 'der' }));
function signingBytes(payload) { return Buffer.concat([DOMAIN, Buffer.from(canonicalJson(payload), 'utf8')]); }
function exactKeys(value, keys, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error(label + ' must be an object');
  const actual = Object.keys(value).sort(), expected = [...keys].sort();
  if (actual.length !== expected.length || actual.some((key, i) => key !== expected[i])) throw new Error(label + ' has missing or unsupported fields');
}
async function safeInput(root, relative, label) {
  const file = path.resolve(root, relative);
  const rel = path.relative(root, file);
  if (!rel || rel === '..' || rel.startsWith('..' + path.sep) || path.isAbsolute(rel)) throw new Error(label + ' must remain inside project root');
  const info = await lstat(file, { bigint: true });
  if (info.isSymbolicLink() || !info.isFile()) throw new Error(label + ' must be a regular non-symlink file');
  const resolved = await realpath(file);
  const realRelative = path.relative(root, resolved);
  if (!realRelative || realRelative === '..' || realRelative.startsWith('..' + path.sep) || path.isAbsolute(realRelative)) throw new Error(label + ' resolves outside project root');
  const handle = await open(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  try {
    const before = await handle.stat({ bigint: true });
    if (before.dev !== info.dev || before.ino !== info.ino || before.size !== info.size || before.mtimeNs !== info.mtimeNs || before.ctimeNs !== info.ctimeNs) throw new Error(label + ' identity changed before reading');
    const bytes = await handle.readFile();
    const after = await handle.stat({ bigint: true });
    if (before.dev !== after.dev || before.ino !== after.ino || before.size !== after.size ||
        before.mtimeNs !== after.mtimeNs || before.ctimeNs !== after.ctimeNs) throw new Error(label + ' changed while reading');
    return { bytes, file, relative: rel.split(path.sep).join('/') };
  } finally { await handle.close(); }
}
async function atomicWrite(root, relative, bytes) {
  const output = path.resolve(root, relative);
  const rel = path.relative(root, output);
  if (!rel || rel === '..' || rel.startsWith('..' + path.sep) || path.isAbsolute(rel)) throw new Error('Signed report output must remain inside project root');
  const parent = path.dirname(output);
  await mkdir(parent, { recursive: true });
  const realRoot = await realpath(root), realParent = await realpath(parent);
  const realRel = path.relative(realRoot, realParent);
  if (realRel === '..' || realRel.startsWith('..' + path.sep) || path.isAbsolute(realRel)) throw new Error('Signed report output directory escapes project root');
  const temp = path.join(realParent, '.vsa-security-' + process.pid + '-' + Date.now() + '.tmp');
  const handle = await open(temp, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0), 0o600);
  try { await handle.writeFile(bytes); await handle.sync(); } finally { await handle.close(); }
  try { await rename(temp, output); } catch (error) { await unlink(temp).catch(() => {}); throw error; }
  return output;
}
export async function signSecurityReport(directory, options = {}) {
  const root = await realpath(path.resolve(directory));
  const input = await safeInput(root, options.report ?? '.vsa/security-report.json', 'Security report');
  let report;
  try { report = JSON.parse(input.bytes.toString('utf8')); } catch (error) { throw new Error('Security report is invalid JSON: ' + error.message); }
  if (report?.format !== REPORT_FORMAT) throw new Error('Input is not a vsa-security-report/v1 report');
  const keyPath = path.resolve(root, options.privateKey ?? '.vsa/keys/ed25519-private.pem');
  const keyInput = await safeInput(root, options.privateKey ?? '.vsa/keys/ed25519-private.pem', 'Private key');
  const privateKey = createPrivateKey(keyInput.bytes);
  if (privateKey.asymmetricKeyType !== 'ed25519') throw new Error('Signing key must be Ed25519');
  const publicKey = createPublicKey(privateKey);
  const payload = { format: REPORT_FORMAT, report, reportBytes: input.bytes.toString('base64'), reportSha256: hash(input.bytes) };
  const envelope = {
    format: SIGNED_SECURITY_FORMAT,
    signatureSpec: 'vsa-ed25519-security-report/v1',
    payload,
    signature: { algorithm: 'Ed25519', keyId: fingerprint(publicKey), encoding: 'base64', value: sign(null, signingBytes(payload), privateKey).toString('base64') },
  };
  const destination = await atomicWrite(root, options.out ?? '.vsa/signed-security-report.json', Buffer.from(JSON.stringify(envelope, null, 2) + '\n'));
  return { destination, keyId: envelope.signature.keyId, reportSha256: payload.reportSha256 };
}
export async function verifySecurityReport(directory, options = {}) {
  const root = await realpath(path.resolve(directory));
  const input = await safeInput(root, options.signedReport ?? '.vsa/signed-security-report.json', 'Signed security report');
  let envelope;
  try { envelope = JSON.parse(input.bytes.toString('utf8')); } catch (error) { throw new Error('Signed security report is invalid JSON: ' + error.message); }
  exactKeys(envelope, ['format', 'signatureSpec', 'payload', 'signature'], 'Signed security report');
  if (envelope.format !== SIGNED_SECURITY_FORMAT || envelope.signatureSpec !== 'vsa-ed25519-security-report/v1') throw new Error('Unsupported signed security report format');
  exactKeys(envelope.payload, ['format', 'report', 'reportBytes', 'reportSha256'], 'Signed payload');
  if (envelope.payload.format !== REPORT_FORMAT || envelope.payload.report?.format !== REPORT_FORMAT) throw new Error('Unsupported security report payload');
  if (typeof envelope.payload.reportSha256 !== 'string' || !HEX.test(envelope.payload.reportSha256) ||
      typeof envelope.payload.reportBytes !== 'string' || !BASE64.test(envelope.payload.reportBytes)) throw new Error('Invalid report digest or byte encoding');
  const reportBytes = Buffer.from(envelope.payload.reportBytes, 'base64');
  if (reportBytes.toString('base64') !== envelope.payload.reportBytes || hash(reportBytes) !== envelope.payload.reportSha256) throw new Error('Embedded report bytes do not match report digest');
  let embeddedReport;
  try { embeddedReport = JSON.parse(reportBytes.toString('utf8')); } catch { throw new Error('Embedded report bytes are not valid JSON'); }
  if (canonicalJson(embeddedReport) !== canonicalJson(envelope.payload.report)) throw new Error('Embedded report object does not match bound report bytes');
  exactKeys(envelope.signature, ['algorithm', 'keyId', 'encoding', 'value'], 'Signature');
  if (envelope.signature.algorithm !== 'Ed25519' || envelope.signature.encoding !== 'base64' ||
      typeof envelope.signature.keyId !== 'string' || !HEX.test(envelope.signature.keyId) ||
      typeof envelope.signature.value !== 'string' || !BASE64.test(envelope.signature.value)) throw new Error('Invalid signature metadata');
  const signature = Buffer.from(envelope.signature.value, 'base64');
  if (signature.length !== 64 || signature.toString('base64') !== envelope.signature.value) throw new Error('Ed25519 signature must be canonical 64-byte base64');
  const keyPath = path.resolve(root, options.trustedKey ?? '.vsa/keys/ed25519-public.pem');
  const keyInput = await safeInput(root, options.trustedKey ?? '.vsa/keys/ed25519-public.pem', 'Trusted public key');
  const publicKey = createPublicKey(keyInput.bytes);
  if (publicKey.asymmetricKeyType !== 'ed25519') throw new Error('Trusted key must be Ed25519');
  const keyId = fingerprint(publicKey);
  if (keyId !== envelope.signature.keyId) throw new Error('Trusted public key fingerprint does not match signed report');
  const signatureValid = verify(null, signingBytes(envelope.payload), publicKey, signature);
  if (!signatureValid) throw new Error('Ed25519 security report signature verification failed');
  const reportFile = await safeInput(root, options.report ?? '.vsa/security-report.json', 'Security report');
  const reportMatches = hash(reportFile.bytes) === envelope.payload.reportSha256;
  return { valid: signatureValid && reportMatches, signatureValid, reportMatches, keyId, reportSha256: envelope.payload.reportSha256 };
}
