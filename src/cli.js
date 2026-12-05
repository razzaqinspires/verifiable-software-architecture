#!/usr/bin/env node
import path from 'node:path';
import {
  createAttestation,
  generateSigningKeyPair,
  signAttestation,
  verifyAttestation,
  verifySignedAttestation,
  addTrustedKey,
  listTrustedKeys,
  revokeTrustedKey,
} from './core.js';

const [command, ...args] = process.argv.slice(2);

function parseOptions(values) {
  const positional = [];
  const options = {};
  for (let index = 0; index < values.length; index += 1) {
    const value = values[index];
    if (value.startsWith('--')) {
      const name = value.slice(2);
      const next = values[index + 1];
      if (!next || next.startsWith('--')) throw new Error(`Missing value for --${name}`);
      if (options[name] !== undefined) throw new Error(`Duplicate option: --${name}`);
      options[name] = next;
      index += 1;
    } else {
      positional.push(value);
    }
  }
  return { positional, options };
}

function usage() {
  console.log(`VSA Engine 0.3.0

Commands:
  attest [directory]
  verify [directory]
  keygen [directory] [--out .vsa/keys]
  sign [directory] --private-key <path> [--out .vsa/signed-attestation.json]
  verify-signed [directory] (--trusted-key <path> | --trust-store <path>) [--attestation .vsa/signed-attestation.json]
  trust-add [directory] --public-key <path> --label <name> [--store .vsa/trust-store.json]
  trust-list [directory] [--store .vsa/trust-store.json]
  trust-revoke [directory] --key-id <sha256> [--store .vsa/trust-store.json]

Examples:
  node src/cli.js attest .
  node src/cli.js keygen . --out "$HOME/.local/share/vsa/keys/project-a"
  node src/cli.js sign . --private-key "$HOME/.local/share/vsa/keys/project-a/ed25519-private.pem"
  node src/cli.js verify-signed . --trusted-key "$HOME/.config/vsa/trust/project-a-public.pem"

Security:
  Keep private keys secret and outside source control.
  Authenticate the trusted public key independently; do not trust a same-folder key by default.`);
}

function printDifferences(result) {
  for (const [label, values] of [['Changed', result.changed], ['Missing', result.missing], ['Added', result.added]]) {
    if (values.length) console.log(`${label}:\n${values.map((value) => `  - ${value}`).join('\n')}`);
  }
}

try {
  const { positional, options } = parseOptions(args);
  const directory = positional[0] ?? '.';
  const storePath = path.resolve(directory, options.store ?? '.vsa/trust-store.json');
  if (positional.length > 1) throw new Error('Only one directory argument is supported');

  if (command === 'attest') {
    const { attestation, destination } = await createAttestation(directory);
    console.log(`Attestation created: ${destination}\nFormat: ${attestation.format}\nFiles: ${attestation.fileCount}\nSHA-256 root: ${attestation.rootDigest}`);
  } else if (command === 'verify') {
    const result = await verifyAttestation(directory);
    console.log(result.valid ? 'VERIFICATION PASSED' : 'VERIFICATION FAILED');
    console.log(`Format: ${result.format}\nExpected: ${result.expectedRootDigest}\nActual:   ${result.actualRootDigest}`);
    printDifferences(result);
    if (!result.valid) process.exitCode = 1;
  } else if (command === 'keygen') {
    const outputDirectory = path.resolve(directory, options.out ?? '.vsa/keys');
    const result = await generateSigningKeyPair(outputDirectory);
    console.log(`Ed25519 key pair created\nPrivate: ${result.privateKeyPath}\nPublic:  ${result.publicKeyPath}\nKey ID:  ${result.keyId}\n\nKeep the private key secret. Back it up offline; do not commit it.`);
  } else if (command === 'sign') {
    if (!options['private-key']) throw new Error('sign requires --private-key <path>');
    const privateKeyPath = path.resolve(directory, options['private-key']);
    const result = await signAttestation(directory, privateKeyPath, { outputPath: options.out });
    console.log(`Signed attestation created: ${result.destination}\nEd25519 key ID: ${result.keyId}`);
  } else if (command === 'verify-signed') {
    if (!options['trusted-key'] && !options['trust-store']) throw new Error('verify-signed requires --trusted-key or --trust-store');
    if (options['trusted-key'] && options['trust-store']) throw new Error('Choose only one trust source');
    const trustedKeyPath = options['trusted-key'] ? path.resolve(directory, options['trusted-key']) : null;
    const result = await verifySignedAttestation(directory, trustedKeyPath, { attestationPath: options.attestation, trustStorePath: options['trust-store'], keyId: options['key-id'] });
    console.log(result.valid ? 'SIGNED VERIFICATION PASSED' : 'SIGNED VERIFICATION FAILED');
    console.log(`Signature: ${result.signatureValid ? 'VALID' : 'INVALID'}\nContent:   ${result.contentValid ? 'MATCH' : 'MISMATCH'}\nKey ID:    ${result.keyId}\nExpected:  ${result.expectedRootDigest}\nActual:    ${result.actualRootDigest}`);
    printDifferences(result);
    if (!result.valid) process.exitCode = 1;
  } else if (command === 'trust-add') {
    if (!options['public-key'] || !options.label) throw new Error('trust-add requires --public-key and --label');
    const result = await addTrustedKey(path.resolve(directory, options['public-key']), storePath, options.label);
    console.log(`Trusted key added\nLabel: ${result.label}\nKey ID: ${result.keyId}\nStore: ${storePath}`);
  } else if (command === 'trust-list') {
    const entries = await listTrustedKeys(storePath);
    if (!entries.length) console.log('Trust store is empty');
    for (const entry of entries) console.log(`${entry.status.toUpperCase()}  ${entry.keyId}  ${entry.label}`);
  } else if (command === 'trust-revoke') {
    if (!options['key-id']) throw new Error('trust-revoke requires --key-id');
    const result = await revokeTrustedKey(storePath, options['key-id']);
    console.log(`Key revoked: ${result.keyId}\nAt: ${result.revokedAt}`);
  } else if (command === undefined || command === 'help' || command === '--help' || command === '-h') {
    usage();
  } else {
    usage();
    process.exitCode = 2;
  }
} catch (error) {
  console.error(`VSA error: ${error.message}`);
  process.exitCode = 1;
}
