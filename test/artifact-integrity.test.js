import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, symlink, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { verifyLocalPackageArtifacts } from '../src/artifact-integrity.js';

async function fixture(t, { resolved = 'file:artifacts/example.tgz', integrity = null, bytes = 'package bytes' } = {}) {
  const root = await mkdtemp(path.join(tmpdir(), 'vsa-artifact-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  await mkdir(path.join(root, 'artifacts'), { recursive: true });
  await writeFile(path.join(root, 'artifacts/example.tgz'), bytes);
  const packageRecord = { name: 'example', version: '1.2.3', resolved };
  if (integrity !== null) packageRecord.integrity = integrity;
  await writeFile(path.join(root, 'package-lock.json'), JSON.stringify({
    name: 'fixture', version: '1.0.0', lockfileVersion: 3,
    packages: { '': { name: 'fixture', version: '1.0.0' }, 'node_modules/example': packageRecord },
  }));
  return root;
}
function sri(bytes, algorithm = 'sha512') {
  return algorithm + '-' + createHash(algorithm).update(bytes).digest('base64');
}

test('verifies local npm tarball bytes against strongest SRI digest', async (t) => {
  const bytes = 'package bytes';
  const root = await fixture(t, { integrity: sri(bytes) });
  const { report } = await verifyLocalPackageArtifacts(root);
  assert.equal(report.summary.verified, 1);
  assert.equal(report.summary.failed, 0);
  assert.equal(report.artifacts[0].status, 'verified');
  assert.equal(report.artifacts[0].sha256, createHash('sha256').update(bytes).digest('hex'));
});

test('reports tarball bytes that do not match the lockfile digest', async (t) => {
  const root = await fixture(t, { integrity: sri('different bytes') });
  const { report } = await verifyLocalPackageArtifacts(root);
  assert.equal(report.summary.mismatch, 1);
  assert.equal(report.summary.passed, false);
});

test('hashes local tarball but fails when integrity metadata is missing', async (t) => {
  const root = await fixture(t);
  const { report } = await verifyLocalPackageArtifacts(root);
  assert.equal(report.summary.missingIntegrity, 1);
  assert.equal(report.artifacts[0].sha256, createHash('sha256').update('package bytes').digest('hex'));
});

test('rejects a local artifact path that escapes the project root', async (t) => {
  const root = await fixture(t, { resolved: 'file:../outside.tgz', integrity: sri('outside') });
  const { report } = await verifyLocalPackageArtifacts(root);
  assert.equal(report.summary.unsafePath, 1);
});

test('rejects a symbolic link used as a local tarball', async (t) => {
  const root = await fixture(t, { integrity: sri('package bytes') });
  await rm(path.join(root, 'artifacts/example.tgz'));
  await symlink(path.join(root, 'package-lock.json'), path.join(root, 'artifacts/example.tgz'));
  const { report } = await verifyLocalPackageArtifacts(root);
  assert.equal(report.summary.verificationErrors, 1);
});

test('reports a missing local tarball without aborting the whole scan', async (t) => {
  const root = await fixture(t, { integrity: sri('package bytes') });
  await rm(path.join(root, 'artifacts/example.tgz'));
  const { report } = await verifyLocalPackageArtifacts(root);
  assert.equal(report.summary.unavailable, 1);
});

test('ignores remote tarball sources and non-package root entries', async (t) => {
  const root = await fixture(t, { integrity: sri('package bytes') });
  const lockPath = path.join(root, 'package-lock.json');
  const lock = JSON.parse(await (await import('node:fs/promises')).readFile(lockPath, 'utf8'));
  lock.packages['node_modules/remote'] = { name: 'remote', version: '2.0.0', resolved: 'https://registry.example/remote.tgz', integrity: sri('remote') };
  await writeFile(lockPath, JSON.stringify(lock));
  const { report } = await verifyLocalPackageArtifacts(root);
  assert.equal(report.summary.localArtifacts, 1);
});

test('rejects unsupported SHA-1-only integrity metadata', async (t) => {
  const root = await fixture(t, { integrity: sri('package bytes', 'sha1') });
  const { report } = await verifyLocalPackageArtifacts(root);
  assert.equal(report.summary.unsupportedIntegrity, 1);
});

test('rejects an absolute file URL outside the project root', async (t) => {
  const root = await fixture(t, { resolved: 'file:/etc/passwd', integrity: sri('x') });
  const { report } = await verifyLocalPackageArtifacts(root);
  assert.equal(report.summary.unsafePath, 1);
});

test('uses the strongest supported SRI algorithm when multiple digests exist', async (t) => {
  const bytes = 'package bytes';
  const weaker = sri('different bytes', 'sha256');
  const stronger = sri(bytes, 'sha512');
  const root = await fixture(t, { integrity: weaker + ' ' + stronger });
  const { report } = await verifyLocalPackageArtifacts(root);
  assert.equal(report.summary.verified, 1);
});

test('malformed SRI metadata is reported as a failure', async (t) => {
  const root = await fixture(t, { integrity: 'sha512-not-valid-base64!' });
  const { report } = await verifyLocalPackageArtifacts(root);
  assert.equal(report.summary.malformedIntegrity, 1);
});

test('custom report paths cannot escape the .vsa evidence directory', async (t) => {
  const root = await fixture(t, { integrity: sri('package bytes') });
  await assert.rejects(() => verifyLocalPackageArtifacts(root, { out: '../outside.json' }), /remain inside \.vsa/);
});
