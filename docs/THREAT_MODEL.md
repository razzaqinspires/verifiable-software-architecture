# Threat Model

## Purpose
This document states the security claims and limitations of the current research prototype. It is not a certification or proof of security.

## Assets
Source-file contents and path identities; integrity evidence; future signing keys and trust-policy configuration; build inputs, outputs, and provenance records.

## Adversaries
Accidental modification or corruption; local processes able to alter project files; attackers able to alter both source and unsigned evidence; compromised dependencies or build environments (future scope).

## v0.1 claims
The engine can detect added, missing, or modified regular files when comparing a project tree against an authentic, unchanged attestation.

## Explicit non-claims
v0.1 does not establish author identity, creation time, attestation authenticity, source safety, honest build execution, deployed artifact identity, dependency trust, or filesystem stability during traversal. An attacker who can replace both project tree and unsigned attestation can create a matching pair.

## Planned mitigations
Ed25519 signatures and explicit trust roots; key rotation and revocation; canonical versioned schemas; race-resistant traversal and streaming hashing; build provenance; dependency inventory; reproducible-build comparison; independent verifier and adversarial test vectors.

A valid signature only proves that a holder of the corresponding private key signed particular bytes. It does not prove that the signed claim is true or the software is safe.
