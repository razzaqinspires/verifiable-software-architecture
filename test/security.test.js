import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, readFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { auditSupplyChain } from '../src/security.js';

async function fixture(t, mutate = {}) {
  const root = await mkdtemp(path.join(os.tmpdir(), 'vsa-security-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const manifest = { name: 'fixture', version: '1.0.0', dependencies: { safe: '^1.0.0' } };
  const lock = {
    name: 'fixture', version: '1.0.0', lockfileVersion: 3, requires: true,
    packages: {
      '': { name: 'fixture', version: '1.0.0', dependencies: { safe: '^1.0.0' } },
      'node_modules/safe': {
        version: '1.2.3', resolved: 'https://registry.npmjs.org/safe/-/safe-1.2.3.tgz',
        integrity: 'sha512-' + Buffer.alloc(64, 7).toString('base64'), license: 'MIT',
      },
    },
  };
  const policy = {
    format: 'vsa-security-policy/v1', requireIntegrity: true, requireHttps: true,
    allowedRegistryHosts: ['registry.npmjs.org'], allowedLicenses: ['MIT'], deniedLicenses: ['AGPL-3.0-only'], unknownLicense: 'fail',
    ...mutate.policy,
  };
  Object.assign(manifest, mutate.manifest ?? {});
  if (mutate.lock) Object.assign(lock, mutate.lock);
  await writeFile(path.join(root, 'package.json'), JSON.stringify(manifest));
  await writeFile(path.join(root, 'package-lock.json'), JSON.stringify(lock));
  await writeFile(path.join(root, 'policy.json'), JSON.stringify(policy));
  return root;
}

test('clean lockfile and policy produce a passing report', async (t) => {
  const root = await fixture(t);
  const result = await auditSupplyChain(root, { policy: 'policy.json', out: '.vsa/report.json' });
  assert.equal(result.report.passed, true);
  assert.equal(result.report.summary.packagesScanned, 1);
  assert.equal(result.report.advisoryEvidence.status, 'not-evaluated');
  assert.equal(JSON.parse(await readFile(path.join(root, '.vsa/report.json'), 'utf8')).format, 'vsa-security-report/v1');
});

test('missing package integrity is a blocking finding', async (t) => {
  const root = await fixture(t);
  const lock = JSON.parse(await readFile(path.join(root, 'package-lock.json'), 'utf8'));
  delete lock.packages['node_modules/safe'].integrity;
  await writeFile(path.join(root, 'package-lock.json'), JSON.stringify(lock));
  const result = await auditSupplyChain(root, { policy: 'policy.json' });
  assert.equal(result.report.findings.some((f) => f.ruleId === 'VSA-SC-INTEGRITY-MISSING'), true);
  assert.equal(result.report.passed, false);
});

test('non-HTTPS registry and unapproved host are blocked', async (t) => {
  const root = await fixture(t);
  const lock = JSON.parse(await readFile(path.join(root, 'package-lock.json'), 'utf8'));
  lock.packages['node_modules/safe'].resolved = 'http://evil.example/safe.tgz';
  await writeFile(path.join(root, 'package-lock.json'), JSON.stringify(lock));
  const result = await auditSupplyChain(root, { policy: 'policy.json' });
  assert.equal(result.report.findings.some((f) => f.ruleId === 'VSA-SC-HTTPS'), true);
});

test('denied license is blocked', async (t) => {
  const root = await fixture(t);
  const lock = JSON.parse(await readFile(path.join(root, 'package-lock.json'), 'utf8'));
  lock.packages['node_modules/safe'].license = 'AGPL-3.0-only';
  await writeFile(path.join(root, 'package-lock.json'), JSON.stringify(lock));
  const result = await auditSupplyChain(root, { policy: 'policy.json' });
  assert.equal(result.report.findings.some((f) => f.ruleId === 'VSA-SC-LICENSE-DENIED'), true);
});

test('exact-version advisory feed reports vulnerable dependency', async (t) => {
  const root = await fixture(t);
  const feed = { format: 'vsa-advisory-feed/v1', advisories: [{
    id: 'VSA-TEST-001', package: 'safe', ecosystem: 'npm', affectedVersions: ['1.2.3'], severity: 'high', summary: 'Test advisory',
  }] };
  await writeFile(path.join(root, 'advisories.json'), JSON.stringify(feed));
  const result = await auditSupplyChain(root, { policy: 'policy.json', advisories: 'advisories.json' });
  assert.equal(result.report.advisoryEvidence.status, 'evaluated');
  assert.equal(result.report.findings.some((f) => f.ruleId === 'VSA-SC-ADVISORY'), true);
  assert.equal(result.report.passed, false);
});

test('non-matching advisory version does not report the package', async (t) => {
  const root = await fixture(t);
  const feed = { format: 'vsa-advisory-feed/v1', advisories: [{
    id: 'VSA-TEST-002', package: 'safe', ecosystem: 'npm', affectedVersions: ['1.2.2'], severity: 'high', summary: 'Test advisory',
  }] };
  await writeFile(path.join(root, 'advisories.json'), JSON.stringify(feed));
  const result = await auditSupplyChain(root, { policy: 'policy.json', advisories: 'advisories.json' });
  assert.equal(result.report.advisoryEvidence.matchedFindings, 0);
});

test('manifest and lock root dependency mismatch is blocked', async (t) => {
  const root = await fixture(t);
  const lock = JSON.parse(await readFile(path.join(root, 'package-lock.json'), 'utf8'));
  lock.packages[''].dependencies.safe = '^2.0.0';
  await writeFile(path.join(root, 'package-lock.json'), JSON.stringify(lock));
  const result = await auditSupplyChain(root, { policy: 'policy.json' });
  assert.equal(result.report.findings.some((f) => f.ruleId === 'VSA-SC-LOCK-DECLARATIONS'), true);
});

test('malformed advisory schema is rejected', async (t) => {
  const root = await fixture(t);
  await writeFile(path.join(root, 'advisories.json'), JSON.stringify({ format: 'bad', advisories: [] }));
  await assert.rejects(() => auditSupplyChain(root, { policy: 'policy.json', advisories: 'advisories.json' }), /Unsupported advisory feed format/);
});

test('unsafe report output path is rejected', async (t) => {
  const root = await fixture(t);
  await assert.rejects(() => auditSupplyChain(root, { policy: 'policy.json', out: '../outside.json' }), /must remain inside/);
});


test('malformed SRI integrity metadata is blocked', async (t) => {
  const root = await fixture(t);
  const lock = JSON.parse(await readFile(path.join(root, 'package-lock.json'), 'utf8'));
  lock.packages['node_modules/safe'].integrity = 'sha512-not-valid';
  await writeFile(path.join(root, 'package-lock.json'), JSON.stringify(lock));
  const result = await auditSupplyChain(root, { policy: 'policy.json' });
  assert.equal(result.report.findings.some((f) => f.ruleId === 'VSA-SC-INTEGRITY-MALFORMED'), true);
});

test('manifest must declare package identity', async (t) => {
  const root = await fixture(t);
  await writeFile(path.join(root, 'package.json'), JSON.stringify({ version: '1.0.0' }));
  await assert.rejects(() => auditSupplyChain(root, { policy: 'policy.json' }), /non-empty name and version/);
});
