import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { verifyCrossManagerArtifacts } from '../src/cross-manager-artifact-integrity.js';

async function fixture(t, lockfile, make) {
  const root = await mkdtemp(path.join(tmpdir(), 'vsa-cross-artifact-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  await mkdir(path.join(root, 'vendor'));
  const bytes = Buffer.from('local package tarball');
  await writeFile(path.join(root, 'vendor/pkg.tgz'), bytes);
  const integrity = 'sha512-' + createHash('sha512').update(bytes).digest('base64');
  await writeFile(path.join(root, lockfile), make(integrity));
  return root;
}
test('verifies pnpm v9 local tarball in nested resolution map', async (t) => {
  const root = await fixture(t, 'pnpm-lock.yaml', (sri) => [
    "lockfileVersion: '9.0'", 'packages:', '  pkg@1.0.0:', '    resolution:',
    '      tarball: file:vendor/pkg.tgz', '      integrity: ' + sri, 'snapshots: {}', ''
  ].join('\n'));
  const { report } = await verifyCrossManagerArtifacts(root);
  assert.equal(report.summary.verified, 1);
  assert.equal(report.packageManager, 'pnpm');
});
test('verifies pnpm v6 local tarball in inline resolution map', async (t) => {
  const root = await fixture(t, 'pnpm-lock.yaml', (sri) => [
    "lockfileVersion: '6.0'", 'packages:', '  /pkg@1.0.0:',
    '    resolution: {tarball: file:vendor/pkg.tgz, integrity: ' + sri + '}', ''
  ].join('\n'));
  const { report } = await verifyCrossManagerArtifacts(root);
  assert.equal(report.summary.verified, 1);
});
test('verifies Yarn Classic local tarball SRI', async (t) => {
  const root = await fixture(t, 'yarn.lock', (sri) => [
    '# yarn lockfile v1', 'pkg@file:vendor/pkg.tgz:', '  version "1.0.0"',
    '  resolved "file:vendor/pkg.tgz"', '  integrity ' + sri, ''
  ].join('\n'));
  const { report } = await verifyCrossManagerArtifacts(root, { lockfile: 'yarn.lock' });
  assert.equal(report.summary.verified, 1);
  assert.equal(report.packageManager, 'yarn-classic');
});
test('fails closed when local artifact integrity is missing', async (t) => {
  const root = await fixture(t, 'yarn.lock', () => [
    '# yarn lockfile v1', 'pkg@file:vendor/pkg.tgz:', '  version "1.0.0"',
    '  resolved "file:vendor/pkg.tgz"', ''
  ].join('\n'));
  const { report } = await verifyCrossManagerArtifacts(root, { lockfile: 'yarn.lock' });
  assert.equal(report.summary.missingIntegrity, 1);
});
test('rejects unsafe pnpm local package paths', async (t) => {
  const root = await fixture(t, 'pnpm-lock.yaml', (sri) => [
    "lockfileVersion: '9.0'", 'packages:', '  pkg@1.0.0:',
    '    resolution: {tarball: file:../outside.tgz, integrity: ' + sri + '}', 'snapshots: {}', ''
  ].join('\n'));
  const { report } = await verifyCrossManagerArtifacts(root);
  assert.equal(report.summary.unsafePath, 1);
});
test('does not interpret Yarn Berry checksum records as Classic SRI', async (t) => {
  const root = await fixture(t, 'yarn.lock', () => '__metadata:\n  version: 6\n');
  await assert.rejects(() => verifyCrossManagerArtifacts(root, { lockfile: 'yarn.lock' }), /Only Yarn Classic/);
});
