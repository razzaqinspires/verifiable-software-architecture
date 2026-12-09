# Roadmap

## v0.1 — Source integrity inventory

Completed prototype: SHA-256 file inventory, aggregate digest, JSON attestation, CLI, and baseline tests.

## v0.2 — Ed25519 Cryptographic Trust Layer

Implemented: versioned length-prefixed tree digest, strict attestation schema, Ed25519 key generation/signing/verification, key fingerprints, explicit trust anchor, canonical payload encoding, signature domain separation, legacy v0.1 read compatibility and negative tests.

## v0.3 — Local trust store and key lifecycle

Implemented: versioned local trust-store format, public-key registration, active/revoked states, signed verification through active keys, fingerprint revalidation, duplicate-key rejection and temporary-file replacement.

Deferred: signed/synchronized trust bundles, automated expiration and remote revocation distribution.

## v0.4 — Build Provenance & Dependency Evidence Engine

Implemented prototype scope:
- Build recorder executes a supplied command and records command text, working directory, timestamps, exit status and signal.
- Pre-build material collector records normalized relative paths, byte sizes and SHA-256 digests.
- Material digest uses domain-separated canonical JSON encoding.
- Explicit artifact collector recursively hashes selected file and directory outputs.
- Declared artifact outputs are excluded from the pre-build material inventory.
- Environment allowlist records Node.js version, platform and architecture without serializing ambient environment variables.
- npm scanner reads package.json declarations and package-lock.json v2/v3 resolved package metadata.
- Manifest and lockfile digests are bound to the material list.
- Provenance schema validator, internal consistency checks and local re-measurement.
- CycloneDX 1.5 and SPDX 2.3 JSON export adapters.
- Tests cover dependency extraction, build success/failure, artifact/material tampering, SBOM output and unsafe paths.

Explicitly not implemented in v0.4: signed provenance, remote attestation, trusted build service, transparency log, SLSA or in-toto conformance, Yarn/pnpm resolved dependency parsing, registry verification, vulnerability auditing, complete dependency graph, license-compliance conclusions, external SBOM-validator conformance, hermetic build capture, sandboxing, reproducibility verification or atomic filesystem snapshots.

See [Build Provenance & Dependency Evidence](BUILD-PROVENANCE.md) for the complete format and limitations.

## v0.5 — Reproducible Build & Deterministic Artifact Verification

Implemented prototype scope:
- Streaming SHA-256 artifact hashing through file handles, no-follow opening where supported, file identity checks and mutation checks during hashing.
- Deterministic comparison of two independently recorded v0.4 build provenance documents.
- Checks for build success, exact command, material digest, dependency evidence, allowlisted environment and complete artifact path/size/digest equality.
- Domain-separated artifact-set digest and machine-readable vsa-build-comparison/v1 evidence binding both input provenance files by SHA-256.
- Positive and negative test vectors for identical outputs, artifact drift and unsafe evidence paths.

Not implemented: automated dual-build orchestration, isolated worktree/container creation, environment normalization, nondeterminism diagnosis, hermetic execution, reproducible archive normalization, streaming material snapshots or universal reproducibility claims. The operator must create two independent records from clean worktrees or isolated directories.

## v0.6 — Architecture policy engine

Implemented prototype scope:
- Declarative vsa-architecture-policy/v1 JSON policy with source roots, module assignments, external dependency allowlists, forbidden module edges and forbidden package patterns.
- Literal JavaScript/TypeScript import graph extraction for static imports/exports, require() and dynamic import().
- Module boundary and dependency-direction enforcement with traceable rule IDs.
- Strongly connected component cycle detection.
- Machine-readable vsa-architecture-report/v1 output and non-zero CLI exit on violations.

Limitations: lexical scanning only; computed imports, TypeScript path aliases, package export maps and runtime loading are not resolved. Unassigned source files are reported separately and are not violations by default.


## v0.7 — Security & Supply Chain Verification

Implemented prototype scope:
- npm package manifest and lockfile root/dependency declaration consistency checks.
- SRI integrity metadata presence and syntax checks for SHA-256/384/512.
- HTTPS package-source enforcement and optional registry-host allowlisting.
- Exact observed-license allow/deny policy and explicit handling of unknown license metadata.
- Offline operator-supplied `vsa-advisory-feed/v1` exact-package/exact-version matching.
- Machine-readable `vsa-security-report/v1`, input digests and non-zero exit on blocking findings.
- Ed25519 signed security-report envelope with domain-separated canonical signature payload, exact report-byte digest binding, explicit trusted public-key fingerprint checks, and tamper detection.

Limitations: no tarball download/re-hashing, no registry authentication, no semver-range advisory evaluation, no automatic feed refresh, no SPDX expression parser, no Yarn/pnpm support, and no claim of complete vulnerability coverage.

## v0.8 — Advanced Dependency Intelligence (in progress)

Implemented prototype scope:
- Deterministic npm package-lock v2/v3 dependency graph with nested dependency resolution.
- pnpm lockfile v6/v9 graph parsing and Yarn Classic v1 / Berry metadata-based graph parsing.
- Normalized cross-manager dependency graph output with unresolved selector reporting and deterministic cycle analysis.
- CLI lockfile selection, advisory-feed evaluation and JSON evidence output under .vsa/.
- Runtime, optional and peer dependency edges; optional peer metadata; unresolved dependency reporting and strongly connected component cycle detection.
- Built-in semantic-version range evaluator for exact versions, comparators, caret, tilde, wildcards, hyphen ranges and OR sets, including prerelease gating and numeric prerelease identifier validation.
- Offline range-based advisory matching across direct and transitive package nodes.
- Machine-readable vsa-dependency-intelligence-report/v1 output and dependency-intel CLI command.
- Local npm `file:` tarball verification against strongest supported SHA-256/SHA-384/SHA-512 SRI metadata.
- Local pnpm v6/v9 and Yarn Classic v1 tarball verification against SRI metadata using bounded streaming hashes, path containment and file identity checks.
- Non-extracting TAR/TGZ structural audit: header checksums, member path traversal, duplicate paths, link targets, unsupported special files, truncation, and configurable entry/expanded-size limits.
- Machine-readable npm and cross-manager artifact integrity evidence with dedicated CLI commands.

Not yet implemented: pnpm v13 experimental format, full YAML/Yarn grammar support, workspace protocol resolution, Yarn Berry cache-archive verification, pnpm v13 experimental format, trust-store-integrated security-report verification, signed advisory feeds, complete peer placement/peer-set validation, full npm-semver compatibility, OSV event schema, or proof of exploitability. The evaluator supports a documented subset and is not a drop-in replacement for npm semver.

## v1.0 — Independent verification release

Exit criteria:
- Published versioned format specifications and test vectors.
- Independent verifier implementation or conformance harness.
- Reviewed trust-store, key-revocation and provenance-signing semantics.
- Security review of key handling and filesystem collection.
- Interoperability tests against supported SBOM and attestation standards.
- Clear claim matrix showing implemented, tested and explicitly unsupported capabilities.


## v0.8 — Independent Verification & Conformance Suite

Implemented initial conformance milestone:
- Standalone signed-security-report verifier in \`tools/independent-verifier/\`, with no imports from the production \`src/\` tree.
- Formal JSON Schema for the complete \`vsa-signed-security-report/v1\` envelope and the current \`vsa-security-report/v1\` report fields.
- Normative canonical JSON, domain separation, Ed25519 signature, key fingerprint and exact report-byte binding rules.
- Positive and negative vector catalogue.
- Cross-implementation tests: production signer -> standalone verifier, and independent signature construction -> production verifier.
- Portability test that copies only the signed envelope and trusted public key into a separate directory and verifies without the original project report file.
- Manipulation tests for signature, payload, report bytes, digest, format, trusted key and external report drift.
- Node.js 22/24 CI coverage.

Scope boundary: this suite currently conforms only to the VSA signed security-report v1 profile. It does not claim conformance to SLSA, in-toto, DSSE, SPDX or CycloneDX signature profiles. Public-key authenticity remains an out-of-band trust decision; the portable verifier does not yet consume the local VSA trust store or revocation state.
\n\n## v0.9 — Evidence Integrity Bundle (in progress)\n\nImplemented initial milestone:\n- Deterministic `vsa-evidence-bundle/v1` manifest with an explicit SHA-256 hash specification.\n- Format allowlist for supported VSA attestation, provenance, comparison, architecture, security, dependency, artifact-integrity and archive-audit evidence.\n- Exact-byte, size and format binding for each selected evidence file.\n- Safe `.vsa/` path handling, regular-file and symlink rejection, file identity checks, and atomic manifest output.\n- Verification results distinguish verified, changed, missing and unreadable entries.\n- CLI commands `bundle-evidence` and `verify-evidence-bundle`.\n\nScope boundary: the bundle is an integrity manifest, not a signature or trust anchor. It does not re-run semantic validation of each evidence format, authenticate producers, or prove the underlying claims are true.\n