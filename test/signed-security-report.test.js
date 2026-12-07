import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, readFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { generateKeyPairSync } from 'node:crypto';
import { signSecurityReport, verifySecurityReport } from '../src/signed-security-report.js';

async function fixture(t) {
  const root = await mkdtemp(path.join(os.tmpdir(), 'vsa-signed-report-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  await mkdir(path.join(root, '.vsa/keys'), { recursive: true });
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  await writeFile(path.join(root, '.vsa/keys/ed25519-private.pem'), privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  await writeFile(path.join(root, '.vsa/keys/ed25519-public.pem'), publicKey.export({ type: 'spki', format: 'pem' }));
  const report = { format: 'vsa-security-report/v1', passed: true, summary: { packagesScanned: 2, findings: 0 }, findings: [] };
  await writeFile(path.join(root, '.vsa/security-report.json'), JSON.stringify(report, null, 2) + '\n');
  return root;
}
test('signs and verifies an unchanged security report', async (t) => {
  const root = await fixture(t);
  const signed = await signSecurityReport(root);
  const verified = await verifySecurityReport(root);
  assert.equal(verified.valid, true); assert.equal(verified.signatureValid, true); assert.equal(verified.reportMatches, true);
  assert.equal(signed.keyId, verified.keyId);
});
test('detects report changes after signing', async (t) => {
  const root = await fixture(t);
  await signSecurityReport(root);
  const reportPath = path.join(root, '.vsa/security-report.json');
  const report = JSON.parse(await readFile(reportPath, 'utf8')); report.passed = false;
  await writeFile(reportPath, JSON.stringify(report, null, 2) + '\n');
  const verified = await verifySecurityReport(root);
  assert.equal(verified.signatureValid, true); assert.equal(verified.reportMatches, false); assert.equal(verified.valid, false);
});
test('rejects a modified signature envelope', async (t) => {
  const root = await fixture(t);
  await signSecurityReport(root);
  const file = path.join(root, '.vsa/signed-security-report.json');
  const envelope = JSON.parse(await readFile(file, 'utf8')); envelope.payload.report.passed = false;
  await writeFile(file, JSON.stringify(envelope));
  await assert.rejects(() => verifySecurityReport(root), /Embedded report object does not match bound report bytes|signature verification failed/);
});
test('rejects an unrelated trusted public key', async (t) => {
  const root = await fixture(t);
  await signSecurityReport(root);
  const { publicKey } = generateKeyPairSync('ed25519');
  await writeFile(path.join(root, '.vsa/keys/ed25519-public.pem'), publicKey.export({ type: 'spki', format: 'pem' }));
  await assert.rejects(() => verifySecurityReport(root), /fingerprint does not match/);
});
test('rejects unsigned or wrong-format reports', async (t) => {
  const root = await fixture(t);
  await writeFile(path.join(root, '.vsa/security-report.json'), JSON.stringify({ format: 'other' }));
  await assert.rejects(() => signSecurityReport(root), /not a vsa-security-report/);
});
test('rejects unsafe report paths', async (t) => {
  const root = await fixture(t);
  await assert.rejects(() => signSecurityReport(root, { report: '../outside.json' }), /inside project root/);
});
