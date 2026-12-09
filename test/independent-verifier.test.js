import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, readFile, cp, rm } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { generateKeyPairSync, createHash, sign } from 'node:crypto';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { signSecurityReport, verifySecurityReport } from '../src/signed-security-report.js';

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const verifier = path.join(rootDir, 'tools/independent-verifier/verify-signed-security-report.js');
const hash = (data) => createHash('sha256').update(data).digest('hex');
const canonical = (v) => v === null || typeof v !== 'object' ? JSON.stringify(v) : Array.isArray(v) ? '[' + v.map(canonical).join(',') + ']' : '{' + Object.keys(v).sort().map(k => JSON.stringify(k) + ':' + canonical(v[k])).join(',') + '}';
const domain = Buffer.from('VSA-ED25519-SECURITY-REPORT-V1\0');

async function fixture(t) {
  const root = await mkdtemp(path.join(os.tmpdir(), 'vsa-conformance-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  await mkdir(path.join(root, '.vsa/keys'), { recursive: true });
  const pair = generateKeyPairSync('ed25519');
  await writeFile(path.join(root, '.vsa/keys/ed25519-private.pem'), pair.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  await writeFile(path.join(root, '.vsa/keys/ed25519-public.pem'), pair.publicKey.export({ type: 'spki', format: 'pem' }));
  const report = { format: 'vsa-security-report/v1', passed: true, summary: { packagesScanned: 1, findings: 0 }, findings: [] };
  await writeFile(path.join(root, '.vsa/security-report.json'), JSON.stringify(report, null, 2) + '\n');
  return { root, pair };
}
function run(envelope, key, report) {
  const args = [verifier, '--envelope', envelope, '--public-key', key];
  if (report) args.push('--report', report);
  return spawnSync(process.execPath, args, { encoding: 'utf8' });
}
test('production signer is accepted by standalone verifier', async (t) => {
  const { root } = await fixture(t);
  await signSecurityReport(root);
  const result = run(path.join(root, '.vsa/signed-security-report.json'), path.join(root, '.vsa/keys/ed25519-public.pem'), path.join(root, '.vsa/security-report.json'));
  assert.equal(result.status, 0, result.stderr);
  assert.equal(JSON.parse(result.stdout).valid, true);
});
test('standalone verifier accepts portable evidence in a different environment', async (t) => {
  const { root } = await fixture(t);
  await signSecurityReport(root);
  const portable = await mkdtemp(path.join(os.tmpdir(), 'vsa-portable-'));
  t.after(() => rm(portable, { recursive: true, force: true }));
  await cp(path.join(root, '.vsa/signed-security-report.json'), path.join(portable, 'evidence.json'));
  await cp(path.join(root, '.vsa/keys/ed25519-public.pem'), path.join(portable, 'trusted.pem'));
  const result = run(path.join(portable, 'evidence.json'), path.join(portable, 'trusted.pem'));
  assert.equal(result.status, 0, result.stderr);
  assert.equal(JSON.parse(result.stdout).externalReportMatches, null);
});
test('independent signature construction is accepted by production verifier', async (t) => {
  const { root, pair } = await fixture(t);
  const bytes = await readFile(path.join(root, '.vsa/security-report.json'));
  const report = JSON.parse(bytes);
  const payload = { format: 'vsa-security-report/v1', report, reportBytes: bytes.toString('base64'), reportSha256: hash(bytes) };
  const keyId = hash(pair.publicKey.export({ type: 'spki', format: 'der' }));
  const signature = sign(null, Buffer.concat([domain, Buffer.from(canonical(payload))]), pair.privateKey);
  const envelope = { format: 'vsa-signed-security-report/v1', signatureSpec: 'vsa-ed25519-security-report/v1', payload,
    signature: { algorithm: 'Ed25519', keyId, encoding: 'base64', value: signature.toString('base64') } };
  await writeFile(path.join(root, '.vsa/signed-security-report.json'), JSON.stringify(envelope));
  const result = await verifySecurityReport(root);
  assert.equal(result.valid, true);
});
test('rejects signature, payload, embedded bytes, digest and format tampering', async (t) => {
  const { root } = await fixture(t);
  await signSecurityReport(root);
  const envelopePath = path.join(root, '.vsa/signed-security-report.json');
  const keyPath = path.join(root, '.vsa/keys/ed25519-public.pem');
  const original = JSON.parse(await readFile(envelopePath, 'utf8'));
  const cases = [
    (e) => { e.signature.value = (e.signature.value[0] === 'A' ? 'B' : 'A') + e.signature.value.slice(1); },
    (e) => { e.payload.report.passed = false; },
    (e) => { e.payload.reportBytes = Buffer.from('tampered').toString('base64'); },
    (e) => { e.payload.reportSha256 = '0'.repeat(64); },
    (e) => { e.format = 'unknown'; }
  ];
  for (const mutate of cases) {
    const altered = structuredClone(original); mutate(altered);
    await writeFile(envelopePath, JSON.stringify(altered));
    assert.notEqual(run(envelopePath, keyPath).status, 0);
  }
  await writeFile(envelopePath, JSON.stringify(original));
  const wrong = generateKeyPairSync('ed25519');
  await writeFile(keyPath, wrong.publicKey.export({ type: 'spki', format: 'pem' }));
  assert.notEqual(run(envelopePath, keyPath).status, 0);
});
test('external report drift is detected when the verifier is given that report', async (t) => {
  const { root } = await fixture(t);
  await signSecurityReport(root);
  const reportPath = path.join(root, '.vsa/security-report.json');
  await writeFile(reportPath, JSON.stringify({ format: 'vsa-security-report/v1', passed: false }));
  const result = run(path.join(root, '.vsa/signed-security-report.json'), path.join(root, '.vsa/keys/ed25519-public.pem'), reportPath);
  assert.notEqual(result.status, 0);
});
