#!/usr/bin/env node
// Standalone verifier: intentionally has no imports from the VSA implementation.
import { createHash, createPublicKey, verify as verifySignature } from 'node:crypto';
import { readFile } from 'node:fs/promises';

const DOMAIN = Buffer.from('VSA-ED25519-SECURITY-REPORT-V1\0', 'utf8');
const HEX = /^[a-f0-9]{64}$/;
const BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const sha256 = (data) => createHash('sha256').update(data).digest('hex');
function canonicalJson(value) {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return JSON.stringify(value);
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error('Canonical JSON rejects non-finite numbers');
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return '[' + value.map(canonicalJson).join(',') + ']';
  if (typeof value === 'object' && (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)) {
    return '{' + Object.keys(value).sort().map((key) => JSON.stringify(key) + ':' + canonicalJson(value[key])).join(',') + '}';
  }
  throw new Error('Unsupported canonical JSON value');
}
function exactKeys(value, expected, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error(label + ' must be an object');
  const actual = Object.keys(value).sort(), wanted = [...expected].sort();
  if (actual.length !== wanted.length || actual.some((key, i) => key !== wanted[i])) throw new Error(label + ' has missing or unsupported fields');
}
function validateEnvelope(envelope) {
  exactKeys(envelope, ['format', 'signatureSpec', 'payload', 'signature'], 'Envelope');
  if (envelope.format !== 'vsa-signed-security-report/v1' || envelope.signatureSpec !== 'vsa-ed25519-security-report/v1') throw new Error('Unsupported envelope or signature specification');
  exactKeys(envelope.payload, ['format', 'report', 'reportBytes', 'reportSha256'], 'Payload');
  if (envelope.payload.format !== 'vsa-security-report/v1' || envelope.payload.report?.format !== 'vsa-security-report/v1') throw new Error('Unsupported report format');
  if (typeof envelope.payload.reportSha256 !== 'string' || !HEX.test(envelope.payload.reportSha256)) throw new Error('Invalid report SHA-256');
  if (typeof envelope.payload.reportBytes !== 'string' || !BASE64.test(envelope.payload.reportBytes)) throw new Error('Invalid report base64');
  const reportBytes = Buffer.from(envelope.payload.reportBytes, 'base64');
  if (reportBytes.toString('base64') !== envelope.payload.reportBytes || sha256(reportBytes) !== envelope.payload.reportSha256) throw new Error('Embedded report bytes or digest mismatch');
  let embedded;
  try { embedded = JSON.parse(reportBytes.toString('utf8')); } catch { throw new Error('Embedded report bytes are not valid JSON'); }
  if (canonicalJson(embedded) !== canonicalJson(envelope.payload.report)) throw new Error('Embedded report object does not match exact report bytes');
  exactKeys(envelope.signature, ['algorithm', 'keyId', 'encoding', 'value'], 'Signature');
  if (envelope.signature.algorithm !== 'Ed25519' || envelope.signature.encoding !== 'base64' || typeof envelope.signature.keyId !== 'string' || !HEX.test(envelope.signature.keyId)) throw new Error('Invalid signature metadata');
  if (typeof envelope.signature.value !== 'string' || !BASE64.test(envelope.signature.value)) throw new Error('Invalid signature encoding');
  const signature = Buffer.from(envelope.signature.value, 'base64');
  if (signature.length !== 64 || signature.toString('base64') !== envelope.signature.value) throw new Error('Signature must be canonical 64-byte base64');
  return { signature };
}
async function main() {
  const value = (name) => {
    const i = process.argv.indexOf(name);
    if (i < 0 || !process.argv[i + 1] || process.argv[i + 1].startsWith('--')) throw new Error('Missing ' + name);
    return process.argv[i + 1];
  };
  const envelope = JSON.parse(await readFile(value('--envelope'), 'utf8'));
  const { signature } = validateEnvelope(envelope);
  const publicKey = createPublicKey(await readFile(value('--public-key')));
  if (publicKey.asymmetricKeyType !== 'ed25519') throw new Error('Trusted key must be Ed25519');
  const keyId = sha256(publicKey.export({ type: 'spki', format: 'der' }));
  if (keyId !== envelope.signature.keyId) throw new Error('Trusted public-key fingerprint mismatch');
  const signed = Buffer.concat([DOMAIN, Buffer.from(canonicalJson(envelope.payload), 'utf8')]);
  if (!verifySignature(null, signed, publicKey, signature)) throw new Error('Ed25519 signature verification failed');
  let externalReportMatches = null;
  if (process.argv.includes('--report')) externalReportMatches = sha256(await readFile(value('--report'))) === envelope.payload.reportSha256;
  const result = { valid: externalReportMatches !== false, signatureValid: true, externalReportMatches, keyId, reportSha256: envelope.payload.reportSha256 };
  process.stdout.write(JSON.stringify(result, null, 2) + '\n');
  if (!result.valid) process.exitCode = 1;
}
main().catch((error) => { process.stderr.write('Independent verifier: ' + error.message + '\n'); process.exitCode = 1; });
