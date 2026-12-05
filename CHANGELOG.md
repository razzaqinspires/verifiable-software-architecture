# Changelog

## 0.4.0 — Build Provenance & Dependency Evidence Engine

- Added a local build recorder that executes a supplied command and captures command text, timestamps, exit status and signal.
- Added deterministic pre-build source-material inventory and domain-separated materials digest.
- Added explicit recursive artifact collection and SHA-256 output hashing.
- Excluded requested output paths from the pre-build material inventory.
- Added allowlisted environment capture without serializing ambient environment variables.
- Added npm dependency declaration scanning from package.json.
- Added npm package-lock v2/v3 resolved package, integrity, resolved URL and observed license metadata.
- Bound manifest and lockfile digests to the material inventory.
- Sanitized resolved package URLs to scheme and registry origin to avoid exporting URL credentials, paths or query tokens.
- Restricted provenance output to the root .vsa/ evidence directory.
- Added strict v0.4 provenance validation and local materials/artifact re-measurement.
- Added CycloneDX 1.5 and SPDX 2.3 JSON export adapters.
- Added provenance tests and expanded Node.js 22/24 CI checks.
- Documented unsigned provenance, unsupported ecosystems, non-conformance and SBOM limitations.

## 0.3.0 — Local Trust Store & Key Lifecycle

- Added versioned local trust-store schema.
- Added key registration, listing, and revocation commands.
- Added signed verification using active trust-store entries.
- Recompute SPKI fingerprints on every trust-store read.
- Added duplicate-key rejection and temporary-file replacement.
- Added regression tests for trust registration, revocation and fingerprint tampering.
- Deferred build provenance to a separately specified milestone.

## 0.2.0 — Ed25519 Cryptographic Trust Layer

- Added Ed25519 signatures and explicit public-key trust.
- Added strict attestation validation and length-prefixed tree digest.
- Added legacy v0.1 unsigned verification compatibility.
