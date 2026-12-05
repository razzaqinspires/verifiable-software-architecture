# VSA Concept Index

This index maps research concepts, architecture, logic, mathematical definitions, implementation and limitations.

## 1. Core concepts

| Concept | Meaning | Primary reference |
|---|---|---|
| Source inventory | Ordered list of relative paths, file digests and byte sizes | [Formal Model](FORMAL-MODEL.md) |
| File digest | SHA-256 digest of exact file bytes | [Formal Model](FORMAL-MODEL.md) |
| Tree root digest | Domain-separated digest binding every path, size and file digest | [Formal Model](FORMAL-MODEL.md) |
| Attestation | Structured statement about a measured source tree | [Evidence Model](EVIDENCE_MODEL.md) |
| Canonical JSON | Stable serialization of the supported VSA payload | [Cryptographic Trust](CRYPTOGRAPHIC-TRUST.md) |
| Ed25519 signature | Digital signature generated using an Ed25519 private key | [Cryptographic Trust](CRYPTOGRAPHIC-TRUST.md) |
| Key fingerprint | SHA-256 of DER-encoded SubjectPublicKeyInfo | [Cryptographic Trust](CRYPTOGRAPHIC-TRUST.md) |
| Trust anchor | Public key supplied and authenticated independently by the verifier | [Threat Model](THREAT_MODEL.md) |
| Local trust store | Versioned local registry of public keys and revocation states | [Trust Store](TRUST-STORE.md) |
| Build invocation | Executed shell command with time and exit-status evidence | [Build Provenance](BUILD-PROVENANCE.md) |
| Build materials | Pre-build files bound by path, byte size and SHA-256 | [Build Provenance](BUILD-PROVENANCE.md) |
| Build artifacts | Explicitly selected post-build files measured by SHA-256 | [Build Provenance](BUILD-PROVENANCE.md) |
| Dependency declaration | Version range declared in package.json | [Build Provenance](BUILD-PROVENANCE.md) |
| Resolved dependency | Package/version metadata recorded in npm package-lock v2/v3 | [Build Provenance](BUILD-PROVENANCE.md) |
| SBOM adapter | Projection of resolved npm package records into SBOM JSON | [Build Provenance](BUILD-PROVENANCE.md) |
| Artifact-set digest | Domain-separated digest of ordered artifact paths, sizes and file digests | [Formal Model](FORMAL-MODEL.md) |
| Deterministic build comparison | Comparison of independent build evidence under matching declared inputs and environment | [Reproducible Builds](REPRODUCIBLE-BUILDS.md) |
| Independent verification | Recompute evidence and validate it without relying on recorder memory | [Architecture](ARCHITECTURE.md) |

## 2. Architecture map

Source-integrity path:
Project source tree -> deterministic file collector -> SHA-256 inventory -> length-prefixed source root -> vsa-attestation/v2 -> optional Ed25519 signature and trust-store verification.

Build-provenance path:
Project tree -> pre-build materials -> npm dependency scanner -> run command -> output artifact collection -> vsa-build-provenance/v1 -> local re-measurement -> CycloneDX or SPDX export.

Reproducibility path:
Two independent build records -> compare materials, command, dependency evidence and environment -> compare artifact inventories -> vsa-build-comparison/v1.

See [Architecture](ARCHITECTURE.md) for modules, data flow, boundaries and component responsibilities.

## 3. Mathematical and logical model

- H_f = SHA256(file_bytes) — file identity digest.
- R = SHA256(D || U64BE(n) || records) — unambiguous source-tree root.
- C = UTF8(canonical_json(payload)) — deterministic payload encoding.
- sigma = Ed25519.Sign(sk, signature_domain || C) — detached signature.
- M = SHA256(material_domain || UTF8(CanonicalJSON(material_entries))) — v0.4 material digest.
- A = SHA256(artifact_domain || UTF8(CanonicalJSON(artifact_entries))) — v0.5 artifact-set digest.
- VerifyProvenance = BuildSucceeded AND all recorded materials match AND all recorded artifacts match.

Full notation, encoding rules and failure behavior are in [Formal Model](FORMAL-MODEL.md).

## 4. Implementation map

| File | Responsibility |
|---|---|
| src/core.js | Source collection, source hashing, schema validation, key generation, signing and source verification |
| src/provenance.js | Build recorder, npm dependency scanner, provenance validation, streaming artifact measurement, build comparison and SBOM adapters |
| src/cli.js | Command parsing, outputs, exit status and operational warnings |
| test/core.test.js | Source integrity, schema rejection, signatures and trust-store tests |
| test/provenance.test.js | Build capture, dependency extraction, artifact/material drift, build comparison, SBOM exports and unsafe path tests |
| .github/workflows/ci.yml | Node.js 22/24 syntax and automated test matrix |

## 5. Operational flow

See [README](../README.md) for commands and [Build Provenance](BUILD-PROVENANCE.md) for examples, supported dependency input and SBOM output.

## 6. Assurance and limitations

- [Threat Model](THREAT_MODEL.md): claims, adversaries, non-claims and operational trust.
- [Verification Principles](VERIFICATION_PRINCIPLES.md): fail-closed rules.
- [Bug Register](BUG-LOG.md): defects discovered and resolved.
- [Roadmap](ROADMAP.md): planned engineering milestones.
- [References](REFERENCES.md): primary standards and API documentation.
