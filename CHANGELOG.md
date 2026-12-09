# Changelog

## 0.8.0 — Runtime compatibility validation

- Expanded the GitHub Actions CI matrix from Node.js 22/24 to Node.js 22/24/26.
- Kept Node.js 22 as the declared minimum runtime; Node.js 26 is an additional compatibility target, not a new minimum.
- Updated the compatibility documentation to reflect the tested runtime matrix.


## 0.8.0 — Independent verification and conformance milestone

- Added standalone Ed25519 signed-security-report verifier with no imports from the production source tree.
- Added JSON Schema for the signed report envelope and v1 security report payload.
- Documented canonical JSON serialization, domain separation, exact-byte binding, key fingerprinting and trust assumptions.
- Added positive/negative conformance vector catalogue.
- Added cross-implementation signature interoperability tests and portable evidence verification tests.
- Added tamper tests for signature, payload, embedded report bytes, digest, format, trusted key and external report drift.
- Added Node.js 22/24 CI syntax and test coverage.

## v0.8.0 — Signed Security Evidence

- Added Ed25519 signing and verification for `vsa-security-report/v1` reports.
- Added domain-separated canonical signature payloads and SHA-256 binding to the exact serialized report bytes.
- Added explicit public-key fingerprint verification and tamper detection for both signed envelopes and current report files.
- Added `sign-security-report` and `verify-security-report` CLI commands.
- Added tests for successful verification, report tampering, envelope tampering, untrusted keys, unsupported report formats and unsafe paths.

# Changelog

## 0.8.0 — Archive Structural Audit

- Added non-extracting TAR/TGZ inspection with header checksum validation.
- Added rejection of absolute/traversal paths, duplicate members, unsafe symlink/hardlink targets and special device entries.
- Added truncation and end-marker checks plus entry, per-file and expanded-size limits.
- Added `archive-audit` CLI and `vsa-archive-audit/v1` evidence report.
- Added regression tests for valid TAR/TGZ, malformed headers, path traversal, links, duplicate members and size limits.

# Changelog

## 0.8.0 — Cross-Manager Local Artifact Integrity

- Added offline local tarball verification for pnpm lockfile v6/v9 and Yarn Classic v1.
- Added SHA-256/SHA-384/SHA-512 SRI verification, bounded streaming hashes, path containment and file identity checks.
- Added unified `vsa-cross-manager-artifact-integrity/v1` evidence and `cross-artifact-integrity` CLI command.
- Explicitly excluded Yarn Berry cache checksums, pnpm v13, remote artifacts, workspace directories and Git sources.
- Added positive and negative regression fixtures and implementation scope documentation.

## 0.8.0 — Local Package Artifact Integrity Verification

- Added offline verification of local npm `file:` tarball artifacts against package-lock v2/v3 SRI metadata.
- Added streaming SHA-256/SHA-384/SHA-512 hashing and strongest-supported-SRI comparison.
- Added lockfile and artifact regular-file checks, symlink/path containment rejection, and before/after file identity checks.
- Added machine-readable `vsa-artifact-integrity-report/v1` evidence and the `artifact-integrity` CLI command.
- Added negative tests for mismatched bytes, missing/malformed/unsupported integrity, unsafe paths, symlinks, missing artifacts and report path traversal.


## 0.8.0 — Multi-Manager Dependency Graph (continued milestone)

- Added pnpm v6/v9 lockfile readers and Yarn Classic v1 / Berry lockfile readers.
- Added normalized cross-manager dependency graph output, edge kinds, unresolved selector reporting and cycle analysis.
- Added dependency-intel CLI with explicit lockfile selection, offline advisory-feed evaluation and machine-readable report output.
- Added parser regression fixtures and dependency-intelligence specification.

## 0.8.0 — Advanced Dependency Intelligence (continued milestone)

- Added SemVer prerelease gating and rejected numeric prerelease identifiers with leading zeroes.
- Added explicit peer dependency graph edges and optional peer metadata handling.
- Added regression coverage for prerelease matching, required peers and optional peers.

## 0.8.0 — Advanced Dependency Intelligence (initial milestone)

- Added deterministic npm dependency graph with nested package resolution, unresolved edges and cycle detection.
- Added offline semver range evaluator and transitive advisory matching.
- Added dependency-intel CLI and machine-readable dependency intelligence report.
- Added regression tests for ranges, graph resolution, cycles and transitive advisory matches.
- Documented supported semver subset and outstanding v0.8 work.

## 0.7.0 — Security & Supply Chain Verification

- Added local npm lockfile consistency, SRI metadata, HTTPS registry and license policy checks.
- Added offline exact-version advisory feed matching and machine-readable security report.
- Added security-audit CLI command, policy example, regression tests and explicit assurance limitations.

## 0.6.0 — Architecture Policy Engine

- Added declarative architecture policy format vsa-architecture-policy/v1.
- Added JavaScript/TypeScript literal import graph analysis and module assignment.
- Added forbidden module-direction rules, external dependency allowlists and forbidden package checks.
- Added strongly connected component cycle detection.
- Added machine-readable vsa-architecture-report/v1 and architecture-check CLI command.
- Added regression tests for clean graphs, forbidden edges, cycles, forbidden packages and invalid policies.
- Documented lexical scanner limitations and non-claims.

## 0.5.0 — Reproducible Build & Deterministic Artifact Verification

- Added streaming SHA-256 artifact hashing through file handles with file identity and mutation checks.
- Added deterministic comparison of two independently recorded build provenance files.
- Added equality checks for build success, command, materials, dependency evidence, environment and complete artifact inventories.
- Added domain-separated artifact-set digest and vsa-build-comparison/v1 evidence binding both input provenance files.
- Added positive and negative tests for identical builds, artifact drift and unsafe evidence paths.
- Documented the distinction between deterministic comparison and hermetic/universal reproducibility.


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
