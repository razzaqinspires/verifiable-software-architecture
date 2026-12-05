import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {
  exportCycloneDx, exportSpdx, recordBuild, scanNpmDependencies, verifyProvenance,
} from '../src/provenance.js';

async function fixture(fn) {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'vsa-provenance-'));
  try { await fn(directory); } finally { await rm(directory, { recursive: true, force: true }); }
}

const successfulBuild = "node -e \"require('node:fs').mkdirSync('dist',{recursive:true});require('node:fs').writeFileSync('dist/app.js','build-ok')\"";

test('npm scanner binds declarations to lockfile-resolved package metadata', () => fixture(async (directory) => {
  await writeFile(path.join(directory, 'package.json'), JSON.stringify({
    name: 'fixture', version: '1.0.0', dependencies: { 'left-pad': '^1.3.0' },
    devDependencies: { 'test-tool': '~2.0.0' },
  }));
  await writeFile(path.join(directory, 'package-lock.json'), JSON.stringify({
    name: 'fixture', version: '1.0.0', lockfileVersion: 3,
    packages: {
      '': { name: 'fixture', version: '1.0.0', dependencies: { 'left-pad': '^1.3.0' } },
      'node_modules/left-pad': {
        version: '1.3.0', resolved: 'https://build-user:registry-token@registry.npmjs.org/private/secret-package.tgz?auth=do-not-leak',
        integrity: 'sha512-example', license: 'WTFPL',
      },
    },
  }));
  const evidence = await scanNpmDependencies(directory);
  assert.equal(evidence.declarations.length, 2);
  assert.deepEqual(evidence.resolved.map((item) => item.name), ['left-pad']);
  assert.equal(evidence.resolved[0].version, '1.3.0');
  assert.equal(evidence.resolved[0].resolved, 'https://registry.npmjs.org');
  assert.doesNotMatch(JSON.stringify(evidence), /registry-token|do-not-leak|secret-package/);
  assert.match(evidence.manifestSha256, /^[a-f0-9]{64}$/);
  assert.match(evidence.lockfileSha256, /^[a-f0-9]{64}$/);
}));

test('npm scanner rejects a JSON null package manifest', () => fixture(async (directory) => {
  await writeFile(path.join(directory, 'package.json'), 'null');
  await assert.rejects(() => scanNpmDependencies(directory), /package.json must contain a JSON object/);
}));

test('record-build captures command, materials, allowlisted environment and output artifacts', () => fixture(async (directory) => {
  await writeFile(path.join(directory, 'source.txt'), 'input');
  await mkdir(path.join(directory, 'dist'));
  const result = await recordBuild(directory, { command: successfulBuild, artifacts: ['dist'] });
  assert.equal(result.record.buildSucceeded, true);
  assert.equal(result.record.invocation.command, successfulBuild);
  assert.equal(result.record.environment.node, process.version);
  assert.deepEqual(Object.keys(result.record.environment).sort(), ['arch', 'node', 'platform']);
  assert.deepEqual(result.record.artifacts.map((item) => item.path), ['dist/app.js']);
  assert.equal(result.record.materials.entries.some((item) => item.path.startsWith('dist/')), false);
  assert.equal((await verifyProvenance(directory)).valid, true);
}));

test('provenance verification detects changed and added materials and artifacts', () => fixture(async (directory) => {
  await writeFile(path.join(directory, 'source.txt'), 'before');
  await recordBuild(directory, { command: successfulBuild, artifacts: ['dist'] });
  await writeFile(path.join(directory, 'source.txt'), 'after');
  await writeFile(path.join(directory, 'new-source.txt'), 'added');
  await writeFile(path.join(directory, 'dist/app.js'), 'tampered');
  await writeFile(path.join(directory, 'dist/extra.js'), 'extra');
  const result = await verifyProvenance(directory);
  assert.equal(result.valid, false);
  assert.deepEqual(result.materials.changed, ['source.txt']);
  assert.deepEqual(result.materials.added, ['new-source.txt']);
  assert.deepEqual(result.artifacts.changed, ['dist/app.js']);
  assert.deepEqual(result.artifacts.added, ['dist/extra.js']);
}));

test('failed build exit status is recorded and never verifies as a successful build', () => fixture(async (directory) => {
  await mkdir(path.join(directory, 'dist'));
  await writeFile(path.join(directory, 'dist/app.js'), 'old-output');
  const result = await recordBuild(directory, { command: 'node -e "process.exit(7)"', artifacts: ['dist'] });
  assert.equal(result.record.invocation.exitCode, 7);
  assert.equal(result.record.buildSucceeded, false);
  assert.equal((await verifyProvenance(directory)).valid, false);
}));

test('SBOM adapters export resolved packages to CycloneDX 1.5 and SPDX 2.3', () => fixture(async (directory) => {
  await writeFile(path.join(directory, 'package.json'), JSON.stringify({
    name: 'fixture', version: '1.0.0', dependencies: { 'left-pad': '^1.3.0' },
  }));
  await writeFile(path.join(directory, 'package-lock.json'), JSON.stringify({
    name: 'fixture', version: '1.0.0', lockfileVersion: 3,
    packages: {
      '': { name: 'fixture', version: '1.0.0' },
      'node_modules/left-pad': { version: '1.3.0', resolved: 'https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz', integrity: 'sha512-example', license: 'WTFPL' },
    },
  }));
  await recordBuild(directory, { command: successfulBuild, artifacts: ['dist'] });
  const provenance = path.join(directory, '.vsa/provenance.json');
  const cdxPath = path.join(directory, '.vsa/sbom.cdx.json');
  const spdxPath = path.join(directory, '.vsa/sbom.spdx.json');
  const cdx = await exportCycloneDx(provenance, cdxPath);
  const spdx = await exportSpdx(provenance, spdxPath);
  const cdxDocument = JSON.parse(await readFile(cdxPath, 'utf8'));
  const spdxDocument = JSON.parse(await readFile(spdxPath, 'utf8'));
  assert.equal(cdx.componentCount, 1);
  assert.equal(cdxDocument.bomFormat, 'CycloneDX');
  assert.equal(cdxDocument.specVersion, '1.5');
  assert.equal(spdx.componentCount, 1);
  assert.equal(spdxDocument.spdxVersion, 'SPDX-2.3');
  assert.equal(spdxDocument.packages[0].licenseDeclared, 'NOASSERTION');
}));

test('artifact path traversal is rejected before running a command', () => fixture(async (directory) => {
  await assert.rejects(
    () => recordBuild(directory, { command: 'node -e "process.exit(0)"', artifacts: ['../outside'] }),
    /invalid path segment/,
  );
}));

test('reserved VSA evidence directory cannot be collected as an artifact', () => fixture(async (directory) => {
  await assert.rejects(
    () => recordBuild(directory, { command: successfulBuild, artifacts: ['.vsa'] }),
    /Reserved path cannot be an artifact/,
  );
}));
