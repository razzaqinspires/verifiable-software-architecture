# Changelog

## 0.3.0 — Local Trust Store & Key Lifecycle

- Added versioned local trust-store schema.
- Added key registration, listing, and revocation commands.
- Added signed verification using active trust-store entries.
- Recompute SPKI fingerprints on every trust-store read.
- Added duplicate-key rejection and temporary-file replacement.
- Added regression tests for trust registration, revocation, and fingerprint tampering.
- Deferred build provenance to a separately specified milestone.

## 0.2.0 — Ed25519 Cryptographic Trust Layer

- Added Ed25519 signatures and explicit public-key trust.
- Added strict attestation validation and length-prefixed tree digest.
- Added legacy v0.1 unsigned verification compatibility.
