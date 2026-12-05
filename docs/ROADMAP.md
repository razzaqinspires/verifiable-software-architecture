# Roadmap

## v0.1 — Source integrity inventory

Completed prototype: SHA-256 file inventory, aggregate digest, JSON attestation, CLI, and baseline tests.

## v0.2 — Ed25519 Cryptographic Trust Layer

Implemented in this release:

- New versioned and length-prefixed tree digest.
- Strict attestation schema validation and internal root recomputation.
- Ed25519 key generation, signing, and verification.
- Public-key fingerprint and explicit trust-anchor selection.
- Canonical payload encoding and signature domain separation.
- Signed content verification and legacy v0.1 read compatibility.
- Negative tests and updated CI matrix.

## v0.3 — Local trust store and key lifecycle

Implemented in this release:

- Versioned local trust-store format with strict schema validation.
- Public-key registration with operator-supplied labels.
- Active and revoked key states with timestamps.
- Signed verification using an active trust-store entry.
- Public-key fingerprint revalidation on every trust-store read.
- Duplicate-key rejection and temporary-file replacement.

Deferred: signed/synchronized trust bundles, automated expiration, and build provenance. Build provenance requires a separately specified execution-capture and materials/artifact-binding design; it is not claimed in v0.3.

## v0.4 — Build provenance and dependency evidence

Proposed work:

- Build invocation records, explicit materials, environment allowlists, and output artifact digests.
- Provenance schema review against SLSA/in-toto concepts without premature conformance claims.
- Dependency inventory collectors for supported ecosystems.
- SPDX and CycloneDX export or adapters.
- Lockfile digest binding and license/provenance metadata.
- Policy hooks for unpinned, missing, or disallowed dependencies.

## v0.5 — Reproducible-build research

Proposed work:

- Artifact digest capture.
- Repeated-build comparison and normalized environment records.
- Documented nondeterminism classification.
- Stronger file-descriptor-based collection and streaming hashing.

## v0.6 — Architecture policy engine

Proposed work:

- Declarative architecture policy format.
- Module-boundary and dependency-direction rules.
- Cycle detection and forbidden-dependency checks.
- Machine-readable verification results with traceable rule identifiers.

## v1.0 — Independent verification release

Exit criteria:

- Published versioned format specification and test vectors.
- Independent verifier implementation or conformance harness.
- Reviewed trust-store and key-revocation semantics.
- Security review of key handling and filesystem collection.
- Interoperability tests and release provenance.
- Clear claim matrix showing implemented, tested, and explicitly unsupported capabilities.
