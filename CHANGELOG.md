# Changelog

## 0.2.0 — 2026-12-05

### Added
- Ed25519 key-pair generation, signing, and explicit trusted-public-key verification.
- Signed-attestation envelope with SHA-256 SPKI key fingerprint.
- Domain-separated signature input and deterministic VSA canonical JSON profile.
- Length-prefixed, domain-separated tree digest.
- Strict schema and entry validation.
- Legacy v0.1 attestation verification.
- Concept index, formal model, cryptographic trust specification, bug register, and expanded architecture documentation.

### Fixed
- Ambiguous delimiter-based tree-digest record encoding in the new format.
- Locale-dependent path ordering in the new format.
- Missing checks for duplicate entries and internally inconsistent root digests.
- Incomplete Apache License 2.0 file; complete canonical text is now included.

### Security notes
- v0.2 key files are unencrypted PEM; private key storage remains the operator's responsibility.
- The verifier requires an independently trusted public-key path.
- Filesystem scanning is not race-free; build and deployment provenance are not yet included.
