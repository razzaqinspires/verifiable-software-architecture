# Threat Model

## Purpose

This document defines the security claims and limitations of the experimental VSA v0.2 prototype. It is not a certification, formal security proof, or substitute for an independent audit.

## Assets

Source-file bytes and paths; source-tree attestations; signing private keys; trusted public-key fingerprints; signed evidence; future build, dependency, and artifact records.

## Adversaries

- Accidental file corruption or modification.
- A local process able to modify project files or evidence files.
- An attacker able to replace both source and an unsigned attestation.
- An attacker able to alter a signed envelope but not the signing key.
- An attacker able to substitute a public key if the verifier does not authenticate its trust anchor.
- A process able to modify files during filesystem traversal.
- A malicious or compromised signing-key holder.

## v0.2 security claims

When used with an independently authenticated public key, VSA can verify that a v2 attestation was signed by the private key corresponding to that key and that the current project inventory matches the signed inventory. The verifier fails when the payload or signature is modified, when the wrong public key is supplied, or when source content has drifted.

## Explicit non-claims

VSA does not establish a real-world identity, authorization, trusted creation time, safe source code, honest build execution, secure dependencies, deployed artifact identity, or reproducible builds. A valid signature proves control of a key at signing time, not the truth of the signed claim. If the private key is stolen, an attacker can create valid signatures. If a verifier accepts an attacker-controlled public key as trusted, signatures under that key do not establish the intended trust relationship.

## Implementation limitations

- Key files are plaintext PEM; access mode is best effort and platform dependent.
- No password-encrypted private key, HSM, hardware token, revocation list, trust registry, or key expiration.
- No authenticated key discovery or transparency log.
- No race-free or snapshot-isolated filesystem traversal; files may change while being read.
- Files are read fully into memory; very large-file streaming is not implemented.
- Symbolic links and special filesystem entries are rejected.
- The custom canonical JSON profile is narrower than RFC 8785 and is not claimed to be interoperable with JCS implementations.
- The v0.1 legacy verifier handles unsigned attestations for compatibility only.

## Operator responsibilities

Authenticate the trusted public-key fingerprint independently; do not use an unauthenticated public key copied from beside the evidence. Secure and back up private keys, use a separate key path for rotation, distribute trust changes through a secure channel, and treat any unexpected signature or content mismatch as a hard failure.

## Planned mitigations

Managed trust policy, explicit key rotation and revocation semantics, stronger file-descriptor-based collection and snapshot consistency, streaming hashing, build provenance, dependency evidence, reproducible-build comparison, and an independently maintained verifier.
