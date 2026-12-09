import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { createEvidenceBundle, verifyEvidenceBundle } from '../src/evidence-bundle.js';

async function fixture(t) {
  const root = await mkdtemp(path.join(os.tmpdir(), 'vsa-evidence-'));
  await mkdir(path.join(root, '.vsa'));
  t.after(() => rm(root, { recursive: true, force: true }));
  return root;
}

test('creates a deterministic sorted manifest and verifies unchanged evidence bytes', async (t) => {
  const root = await fixture(t);
  await writeFile(path.join(root, '.vsa/security.json'), JSON.stringify({ format: 'vsa-security-report/v1', passed: true }));
  await writeFile(path.join(root, '.vsa/architecture.json'), JSON.stringify({ format: 'vsa-architecture-report/v1', valid: true }));
  const created = await createEvidenceBundle(root, ['.vsa/security.json', '.vsa/architecture.json']);
  assert.deepEqual(created.bundle.entries.map((item) => item.path), ['.vsa/architecture.json', '.vsa/security.json']);
  const verified = await verifyEvidenceBundle(root);
  assert.equal(verified.valid, true);
  assert.equal(verified.summary.verified, 2);
});

test('detects modified evidence bytes and format changes', async (t) => {
  const root = await fixture(t);
  const file = path.join(root, '.vsa/security.json');
  await writeFile(file, JSON.stringify({ format: 'vsa-security-report/v1', passed: true }));
  await createEvidenceBundle(root, ['.vsa/security.json']);
  await writeFile(file, JSON.stringify({ format: 'vsa-security-report/v1', passed: false }));
  const result = await verifyEvidenceBundle(root);
  assert.equal(result.valid, false);
  assert.equal(result.summary.mismatch, 1);
});

test('reports missing evidence files without accepting the bundle', async (t) => {
  const root = await fixture(t);
  await writeFile(path.join(root, '.vsa/security.json'), JSON.stringify({ format: 'vsa-security-report/v1' }));
  await createEvidenceBundle(root, ['.vsa/security.json']);
  await rm(path.join(root, '.vsa/security.json'));
  const result = await verifyEvidenceBundle(root);
  assert.equal(result.valid, false);
  assert.equal(result.summary.missing, 1);
});

test('rejects unsupported evidence formats and unsafe paths during creation', async (t) => {
  const root = await fixture(t);
  await writeFile(path.join(root, '.vsa/unknown.json'), JSON.stringify({ format: 'unknown/v1' }));
  await assert.rejects(() => createEvidenceBundle(root, ['.vsa/unknown.json']), /unsupported evidence format/);
  await assert.rejects(() => createEvidenceBundle(root, ['../outside.json']), /relative path inside \.vsa/);
});

test('rejects symlink evidence files', async (t) => {
  const root = await fixture(t);
  await writeFile(path.join(root, '.vsa/real.json'), JSON.stringify({ format: 'vsa-security-report/v1' }));
  await symlink(path.join(root, '.vsa/real.json'), path.join(root, '.vsa/link.json'));
  await assert.rejects(() => createEvidenceBundle(root, ['.vsa/link.json']), /non-symlink/);
});

test('rejects duplicate paths and self-inclusion', async (t) => {
  const root = await fixture(t);
  await writeFile(path.join(root, '.vsa/security.json'), JSON.stringify({ format: 'vsa-security-report/v1' }));
  await assert.rejects(() => createEvidenceBundle(root, ['.vsa/security.json', '.vsa/security.json']), /Duplicate evidence path/);
  await assert.rejects(() => createEvidenceBundle(root, ['.vsa/evidence-bundle.json']), /cannot include its own output/);
});

test('rejects malformed or tampered bundle metadata', async (t) => {
  const root = await fixture(t);
  await writeFile(path.join(root, '.vsa/security.json'), JSON.stringify({ format: 'vsa-security-report/v1' }));
  await createEvidenceBundle(root, ['.vsa/security.json']);
  const file = path.join(root, '.vsa/evidence-bundle.json');
  const bundle = JSON.parse(await readFile(file, 'utf8'));
  bundle.entries[0].sha256 = '0'.repeat(64);
  await writeFile(file, JSON.stringify(bundle));
  const result = await verifyEvidenceBundle(root);
  assert.equal(result.valid, false);
  assert.equal(result.summary.mismatch, 1);
});
