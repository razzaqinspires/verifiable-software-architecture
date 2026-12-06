import test from 'node:test';
import assert from 'node:assert/strict';
import { satisfies, analyzeNpmDependencyGraph, evaluateAdvisories } from '../src/dependency-intelligence.js';

test('semver evaluator handles comparator, caret, tilde and OR ranges', () => {
  assert.equal(satisfies('1.4.2', '^1.2.0'), true);
  assert.equal(satisfies('2.0.0', '^1.2.0'), false);
  assert.equal(satisfies('1.4.2', '~1.4.0'), true);
  assert.equal(satisfies('1.5.0', '~1.4.0'), false);
  assert.equal(satisfies('2.1.0', '>=2.0.0 <3.0.0'), true);
  assert.equal(satisfies('3.0.0', '1.x || >=3.0.0'), true);
  assert.equal(satisfies('1.2.3', '1.2.0 - 1.2.9'), true);
});
test('semver rejects malformed versions and ranges', () => {
  assert.throws(() => satisfies('v1.2.3', '^1.0.0'), /Invalid installed/);
  assert.throws(() => satisfies('1.2.3', 'banana'), /Invalid semantic version/);
});
test('npm graph resolves nested transitive dependencies deterministically', () => {
  const graph = analyzeNpmDependencyGraph({ packages: {
    '': {},
    'node_modules/a': { version: '1.0.0', dependencies: { b: '^2.0.0' } },
    'node_modules/a/node_modules/b': { version: '2.1.0', dependencies: { c: '^3.0.0' } },
    'node_modules/a/node_modules/c': { version: '3.0.1' },
  } });
  assert.equal(graph.summary.packages, 3);
  assert.equal(graph.summary.edges, 2);
  assert.equal(graph.edges[0].dependency, 'b');
  assert.equal(graph.unresolved.length, 0);
});
test('graph reports unresolved dependencies and strongly connected cycles', () => {
  const graph = analyzeNpmDependencyGraph({ packages: {
    'node_modules/a': { version: '1.0.0', dependencies: { b: '*' } },
    'node_modules/b': { version: '1.0.0', dependencies: { a: '*' } },
    'node_modules/c': { version: '1.0.0', dependencies: { missing: '^1.0.0' } },
  } });
  assert.equal(graph.summary.cycles, 1);
  assert.equal(graph.summary.unresolved, 1);
});
test('range advisory matches transitive nodes', () => {
  const graph = { nodes: [{ path: 'node_modules/a/node_modules/b', name: 'b', version: '2.4.0' }] };
  const result = evaluateAdvisories(graph, { format: 'vsa-advisory-feed/v2', advisories: [
    { id: 'ADV-1', package: 'b', affectedRange: '>=2.0.0 <2.5.0', severity: 'high', summary: 'range test' },
  ] });
  assert.equal(result.summary.findings, 1);
});

test('semver prerelease gating and identifier validation follow core SemVer rules', () => {
  assert.equal(satisfies('1.2.3-beta.2', '^1.2.3'), false);
  assert.equal(satisfies('1.2.3-beta.2', '>=1.2.3-beta.1 <1.2.4'), true);
  assert.equal(satisfies('1.2.4-beta.1', '>=1.2.3-beta.1 <1.2.5'), false);
  assert.throws(() => satisfies('1.2.3-01', '*'), /Invalid installed/);
  assert.equal(satisfies('1.2.3+build.7', '1.2.3'), true);
});
test('npm graph resolves peer dependencies and distinguishes optional peers', () => {
  const graph = analyzeNpmDependencyGraph({ packages: {
    'node_modules/plugin': {
      version: '1.0.0',
      peerDependencies: { host: '^2.0.0', optionalHost: '^1.0.0' },
      peerDependenciesMeta: { optionalHost: { optional: true } },
    },
    'node_modules/host': { version: '2.3.0' },
  } });
  assert.equal(graph.summary.edges, 1);
  assert.equal(graph.edges[0].kind, 'peer');
  assert.equal(graph.edges[0].dependency, 'host');
  assert.equal(graph.summary.unresolved, 0);
});
test('npm graph reports unresolved required peer dependencies', () => {
  const graph = analyzeNpmDependencyGraph({ packages: {
    'node_modules/plugin': { version: '1.0.0', peerDependencies: { host: '^2.0.0' } },
  } });
  assert.equal(graph.summary.unresolved, 1);
  assert.equal(graph.unresolved[0].kind, 'peer');
});
