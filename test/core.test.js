import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { canonicalJson, createAttestation, generateSigningKeyPair, signAttestation, sha256, snapshotDirectory, verifyAttestation, verifySignedAttestation } from '../src/core.js';

async function fixture(fn) {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'vsa-'));
  try { await fn(directory); } finally { await rm(directory, { recursive: true, force: true }); }
}

test('v2 snapshot is deterministic and uses byte length', () => fixture(async (directory) => {
  await writeFile(path.join(directory, 'z.txt'), 'akhir');
  await writeFile(path.join(directory, 'a.txt'), 'é');
  const first = await snapshotDirectory(directory);
  const second = await snapshotDirectory(directory);
  assert.equal(first.rootDigest, second.rootDigest);
  assert.deepEqual(first.entries.map((entry) => entry.path), ['a.txt', 'z.txt']);
  assert.equal(first.entries[0].size, Buffer.byteLength('é'));
}));

test('unchanged v2 project verifies', () => fixture(async (directory) => {
  await writeFile(path.join(directory, 'app.js'), 'ok');
  await createAttestation(directory);
  assert.equal((await verifyAttestation(directory)).valid, true);
}));

test('detects changed, missing, and added paths', () => fixture(async (directory) => {
  await mkdir(path.join(directory, 'src'));
  await writeFile(path.join(directory, 'src/a.js'), 'a');
  await writeFile(path.join(directory, 'gone'), 'x');
  await createAttestation(directory);
  await writeFile(path.join(directory, 'src/a.js'), 'b');
  await rm(path.join(directory, 'gone'));
  await writeFile(path.join(directory, 'new'), 'n');
  const result = await verifyAttestation(directory);
  assert.equal(result.valid, false);
  assert.deepEqual(result.changed, ['src/a.js']);
  assert.deepEqual(result.missing, ['gone']);
  assert.deepEqual(result.added, ['new']);
}));

test('rejects malformed or duplicate attestation entries', () => fixture(async (directory) => {
  await writeFile(path.join(directory, 'one'), '1');
  const { attestation, destination } = await createAttestation(directory);
  attestation.entries.push({ ...attestation.entries[0] });
  attestation.fileCount += 1;
  await writeFile(destination, JSON.stringify(attestation));
  await assert.rejects(() => verifyAttestation(directory), /Duplicate attestation path/);
}));

test('canonical JSON sorts object keys recursively', () => {
  assert.equal(canonicalJson({ z: 1, a: { y: true, b: 'x' } }), '{"a":{"b":"x","y":true},"z":1}');
});

test('Ed25519 signature verifies with explicitly trusted public key', () => fixture(async (directory) => {
  await writeFile(path.join(directory, 'app.js'), 'trusted source');
  await createAttestation(directory);
  const keys = await generateSigningKeyPair(path.join(directory, '.vsa/keys'));
  const signed = await signAttestation(directory, keys.privateKeyPath);
  const result = await verifySignedAttestation(directory, keys.publicKeyPath);
  assert.equal(result.valid, true);
  assert.equal(result.signatureValid, true);
  assert.equal(result.contentValid, true);
  assert.equal(result.keyId, signed.keyId);
}));

test('signature fails when signed payload is modified', () => fixture(async (directory) => {
  await writeFile(path.join(directory, 'app.js'), 'original');
  await createAttestation(directory);
  const keys = await generateSigningKeyPair(path.join(directory, '.vsa/keys'));
  await signAttestation(directory, keys.privateKeyPath);
  const file = path.join(directory, '.vsa/signed-attestation.json');
  const envelope = JSON.parse(await readFile(file, 'utf8'));
  envelope.payload.createdAt = '2026-01-01T00:00:00.000Z';
  await writeFile(file, JSON.stringify(envelope));
  await assert.rejects(() => verifySignedAttestation(directory, keys.publicKeyPath), /signature verification failed/);
}));

test('wrong trusted public key is rejected', () => fixture(async (directory) => {
  await writeFile(path.join(directory, 'app.js'), 'data');
  await createAttestation(directory);
  const signer = await generateSigningKeyPair(path.join(directory, '.vsa/keys/signer'));
  const other = await generateSigningKeyPair(path.join(directory, '.vsa/keys/other'));
  await signAttestation(directory, signer.privateKeyPath);
  await assert.rejects(() => verifySignedAttestation(directory, other.publicKeyPath), /Untrusted signing key/);
}));

test('signature remains valid but source drift fails content verification', () => fixture(async (directory) => {
  await writeFile(path.join(directory, 'app.js'), 'before');
  await createAttestation(directory);
  const keys = await generateSigningKeyPair(path.join(directory, '.vsa/keys'));
  await signAttestation(directory, keys.privateKeyPath);
  await writeFile(path.join(directory, 'app.js'), 'after');
  const result = await verifySignedAttestation(directory, keys.publicKeyPath);
  assert.equal(result.signatureValid, true);
  assert.equal(result.contentValid, false);
  assert.equal(result.valid, false);
  assert.deepEqual(result.changed, ['app.js']);
}));

test('key generation refuses to overwrite an existing private key', () => fixture(async (directory) => {
  await generateSigningKeyPair(path.join(directory, '.vsa/keys'));
  await assert.rejects(() => generateSigningKeyPair(path.join(directory, '.vsa/keys')), /Refusing to overwrite/);
}));

test('length-prefixed paths support newline characters without record ambiguity', () => fixture(async (directory) => {
  const unusualName = 'part\nname.txt';
  await writeFile(path.join(directory, unusualName), 'content');
  await createAttestation(directory);
  assert.equal((await verifyAttestation(directory)).valid, true);
}));

test('legacy v0.1 unsigned attestation remains verifiable', () => fixture(async (directory) => {
  const content = 'legacy';
  await writeFile(path.join(directory, 'legacy.txt'), content);
  const digest = sha256(Buffer.from(content));
  const entries = [{ path: 'legacy.txt', sha256: digest, size: Buffer.byteLength(content) }];
  const legacy = {
    format: 'vsa-attestation/v1', algorithm: 'sha256', subject: '.',
    createdAt: '2026-01-01T00:00:00.000Z', fileCount: 1,
    rootDigest: sha256(`${digest} ${Buffer.byteLength(content)} legacy.txt\n`), entries,
  };
  await mkdir(path.join(directory, '.vsa'));
  await writeFile(path.join(directory, '.vsa/attestation.json'), JSON.stringify(legacy));
  const result = await verifyAttestation(directory);
  assert.equal(result.valid, true);
  assert.equal(result.format, 'vsa-attestation/v1');
}));

test('symbolic links are rejected rather than followed', () => fixture(async (directory) => {
  await writeFile(path.join(directory, 'target.txt'), 'target');
  await symlink(path.join(directory, 'target.txt'), path.join(directory, 'link.txt'));
  await assert.rejects(() => snapshotDirectory(directory), /Symbolic links are not supported/);
}));

test('refuses to sign an attestation after source drift', () => fixture(async (directory) => {
  await writeFile(path.join(directory, 'app.js'), 'before');
  await createAttestation(directory);
  const keys = await generateSigningKeyPair(path.join(directory, '.vsa/keys'));
  await writeFile(path.join(directory, 'app.js'), 'after');
  await assert.rejects(() => signAttestation(directory, keys.privateKeyPath), /Source tree does not match the attestation/);
}));

test('trust store registers, verifies, lists, and revokes keys', () => fixture(async (directory) => {
  await writeFile(path.join(directory, 'app.js'), 'trusted'); await createAttestation(directory);
  const keys = await generateSigningKeyPair(path.join(directory, '.vsa/keys')); await signAttestation(directory, keys.privateKeyPath);
  const store = path.join(directory, '.vsa/trust-store.json');
  const { addTrustedKey, listTrustedKeys, revokeTrustedKey } = await import('../src/core.js');
  await addTrustedKey(keys.publicKeyPath, store, 'release key');
  assert.equal((await listTrustedKeys(store))[0].status, 'active');
  assert.equal((await verifySignedAttestation(directory, null, { trustStorePath: store })).valid, true);
  await revokeTrustedKey(store, keys.keyId);
  assert.equal((await listTrustedKeys(store))[0].status, 'revoked');
  await assert.rejects(() => verifySignedAttestation(directory, null, { trustStorePath: store }), /revoked/);
}));

test('trust store rejects duplicate keys and fingerprint substitution', () => fixture(async (directory) => {
  const keys = await generateSigningKeyPair(path.join(directory, '.vsa/keys')); const store = path.join(directory, '.vsa/trust-store.json');
  const { addTrustedKey, listTrustedKeys } = await import('../src/core.js');
  await addTrustedKey(keys.publicKeyPath, store, 'primary');
  await assert.rejects(() => addTrustedKey(keys.publicKeyPath, store, 'duplicate'), /already exists/);
  const value = JSON.parse(await readFile(store, 'utf8')); value.entries[0].keyId = '0'.repeat(64); await writeFile(store, JSON.stringify(value));
  await assert.rejects(() => listTrustedKeys(store), /fingerprint mismatch/);
}));