# Verifiable Software Architecture (VSA)

**An independent research engine for verifiable software integrity, build provenance, dependency evidence, architecture policy, and evidence-bundle integrity.**

> **Release:** v0.9.0 development — Evidence Integrity Bundle (in progress)  
> **Maturity:** Experimental research prototype; not production security certification software.

VSA produces locally verifiable evidence about source trees, build invocations, inputs, dependencies, output artifacts, and architecture constraints. The core uses Node.js built-in APIs and has no runtime external dependencies. It requires no AI provider or hosted verification service.

## What v0.9 adds (in progress)

- Unified evidence integrity manifests for selected VSA reports using exact-file SHA-256 digests.
- Detection of changed, missing, unsupported, or unsafe evidence files.
- Explicit evidence format allowlist and deterministic path ordering.
- Atomic manifest output under `.vsa/`; no runtime dependencies.

See [Evidence Integrity Bundle](docs/EVIDENCE-BUNDLE.md) for scope and limitations.

## What v0.8 adds

- Deterministic dependency graphs from npm package-lock v2/v3, pnpm lockfile v6/v9, Yarn Classic v1 and Yarn Berry lockfiles.
- Runtime, optional and peer dependency relationship evidence where present in the source lockfile.
- Unresolved dependency selector reporting, strongly connected cycle detection and offline range-based advisory matching.
- Machine-readable `vsa-dependency-intelligence-report/v1` output through `dependency-intel`.
- Offline verification of local npm `file:` tarballs against SHA-256/SHA-384/SHA-512 SRI metadata using `artifact-integrity`.
- Cross-manager local tarball verification for pnpm v6/v9 and Yarn Classic v1 using `cross-artifact-integrity`.

The lockfile readers are deliberately bounded parsers, not full YAML/Yarn implementations. Unknown formats fail closed. pnpm v13 experimental format, full workspace protocol resolution, and complete peer-placement validation are not supported. See [Dependency Intelligence](docs/DEPENDENCY-INTELLIGENCE.md).

## Local artifact integrity verification

Run `node src/cli.js artifact-integrity .` for npm package-lock v2/v3 local tarballs. Run `node src/cli.js cross-artifact-integrity . --lockfile pnpm-lock.yaml` or use `--lockfile yarn.lock` for pnpm v6/v9 and Yarn Classic v1 local tarballs. Both commands compare local bytes against the strongest supported SRI digest and write machine-readable evidence under `.vsa/`. Yarn Berry cache checksums are intentionally excluded because they are not registry SRI. Remote tarballs are not downloaded; installed node_modules validation, archive extraction checks and publisher authentication remain outside this milestone. See [Local Package Artifact Integrity Verification](docs/ARTIFACT-INTEGRITY.md) and [Cross-Manager Local Artifact Integrity](docs/CROSS-MANAGER-ARTIFACT-INTEGRITY.md).

## What v0.7 adds

- npm lockfile and package manifest consistency checks.
- SRI integrity metadata presence and syntax checks.
- HTTPS package source and optional registry-host allowlisting.
- Exact observed-license allow/deny policy.
- Offline, operator-supplied exact-version advisory feed matching.
- Machine-readable `vsa-security-report/v1` evidence with non-zero exit on blocking findings.
- Ed25519-signed security report envelopes with exact report-byte binding and explicit trusted public-key verification.

Vulnerability evaluation is explicitly `not-evaluated` when no advisory feed is supplied. Integrity metadata is not verified against downloaded tarball bytes; advisory matching does not interpret semver ranges. See [Security & Supply Chain Verification](docs/SECURITY-SUPPLY-CHAIN.md).

## What v0.6 adds

- Declarative architecture policy file using vsa-architecture-policy/v1.
- Static dependency graph extraction for literal JavaScript/TypeScript imports, exports, require() and dynamic import().
- Module-boundary rules, external dependency allowlists and forbidden-package checks.
- Circular dependency detection and machine-readable vsa-architecture-report/v1 evidence.
- Non-zero CLI exit status when violations are detected.

The scanner is lexical, not a full compiler or module resolver. Computed imports, TypeScript path aliases, package export maps and runtime loading are outside its current scope.

## What v0.5 adds

- Streaming SHA-256 artifact hashing with file-identity and mid-read mutation checks.
- Deterministic comparison of two independently recorded build-provenance documents.
- Comparison checks for build success, command, source materials, dependency evidence, allowlisted environment and artifact path/hash/size equality.
- Machine-readable vsa-build-comparison/v1 evidence with input-record digests and artifact-set digests.
- Positive and negative test vectors for identical outputs and artifact drift.

The comparison does not execute two builds. Operators must create two independent records from clean worktrees or isolated directories. Matching evidence is a reproducibility signal for the declared inputs and environment, not proof of hermetic or universal reproducibility.

## What v0.4 implements

- All v0.1-v0.3 source integrity, Ed25519 signature, explicit trust-key and local trust-store features.
- A local build recorder that executes the supplied command and captures command text, timestamps, exit status and signal.
- Pre-build source-material inventory with per-file SHA-256, byte sizes and a domain-separated aggregate digest.
- Explicit artifact collection from selected files or directories after build completion.
- Recursive deterministic collection, artifact path validation and symlink rejection.
- Allowlisted environment capture: Node.js version, platform and architecture. Ambient environment variables are not serialized.
- npm dependency declarations from package.json and resolved package records from package-lock.json v2/v3.
- Manifest and lockfile SHA-256 binding to the material inventory; registry URL values are reduced to origin to avoid exporting credentials or tokens.
- Provenance schema validation and local material/artifact re-measurement.
- CycloneDX 1.5 and SPDX 2.3 JSON export adapters.
- Tests and Node.js 22/24 CI matrix.

The provenance format is VSA-specific. It is not an in-toto Statement or a SLSA predicate and does not claim a SLSA build level. SBOM adapters are initial exports and have not yet been validated against official external validators.

## Quick start

Requirements: Node.js 22 or newer.

    npm test

    # Source integrity
    node src/cli.js attest .
    node src/cli.js verify .

    # Run a build and record selected output files
    node src/cli.js record-build . --command "npm run build" --artifact dist

    # Verify material and artifact digests
    node src/cli.js verify-provenance .

    # Compare two independently recorded builds
    node src/cli.js compare-builds . --left .vsa/build-a.json --right .vsa/build-b.json

    # Export dependency evidence as SBOM
    node src/cli.js sbom-cyclonedx .
    node src/cli.js sbom-spdx .

    # Dependency graph (auto-detect a single lockfile)
    node src/cli.js dependency-intel .

    # Or select a lockfile explicitly
    node src/cli.js dependency-intel . --lockfile pnpm-lock.yaml

    # Architecture policy
    node src/cli.js architecture-check .

The build command is executed with system shell semantics and inherits the caller's environment. VSA does not serialize environment variables, but it does store the command string. Do not include passwords, tokens, or other secrets in command arguments. Run only commands you trust.

Evidence files are written under .vsa/ by default, which is excluded from the source inventory and ignored by Git. Keep signing keys outside the project where possible. Never commit private keys.

## Verification model

A successful signed source verification requires a valid source-attestation schema, a matching trusted public-key fingerprint, a valid Ed25519 signature, and a current source inventory that matches the signed inventory. When a local trust store is used, the key must be registered and active.

Provenance verification is a separate check. It re-measures every recorded material and artifact and requires the original build exit status to be successful. V0.4 provenance is unsigned and does not independently authenticate the recorder or record author.

## Evidence integrity bundle

Create a manifest from previously generated evidence files (repeat `--evidence` for each input):

```sh
node src/cli.js bundle-evidence . --evidence .vsa/security-report.json --evidence .vsa/architecture-report.json
```

Verify every listed file against the manifest:

```sh
node src/cli.js verify-evidence-bundle .
```

The bundle checks exact file bytes and recognized format identifiers. It does not re-run the underlying audits, authenticate the evidence producer, or sign the bundle.

## Commands

| Command | Purpose |
|---|---|
| attest [directory] | Create a source-tree attestation |
| verify [directory] | Verify source-tree integrity |
| keygen [directory] [--out path] | Generate an Ed25519 key pair |
| sign [directory] --private-key path | Sign a v0.2 source attestation |
| verify-signed [directory] --trusted-key path | Verify source evidence with an explicit public key |
| verify-signed [directory] --trust-store path | Verify source evidence with an active local trust key |
| trust-add [directory] --public-key path --label name | Register a key after out-of-band fingerprint authentication |
| trust-list [directory] | List active and revoked trust records |
| trust-revoke [directory] --key-id fingerprint | Revoke a key in this local trust store |
| record-build [directory] --command command --artifact path | Execute a command and record build provenance |
| verify-provenance [directory] | Re-measure materials and output artifacts |
| sbom-cyclonedx [directory] | Export dependency evidence as CycloneDX 1.5 JSON |
| sbom-spdx [directory] | Export dependency evidence as SPDX 2.3 JSON |
| architecture-check [directory] | Evaluate module boundaries and dependency policy |
| bundle-evidence [directory] | Create a SHA-256 manifest for selected VSA evidence files |
| verify-evidence-bundle [directory] | Verify evidence files against a bundle manifest |
| bundle-evidence [directory] | Create a SHA-256 manifest for selected VSA evidence files |\n| verify-evidence-bundle [directory] | Verify evidence files against a bundle manifest |\n| dependency-intel [directory] | Build normalized npm/pnpm/Yarn dependency graph and evaluate an optional offline advisory feed |
| artifact-integrity [directory] | Verify local npm file: tarball bytes against lockfile SRI metadata |
| security-audit [directory] | Audit npm lockfile evidence against security policy |

See [Architecture Policy Engine](docs/ARCHITECTURE-POLICY.md) for policy schema and scanner boundaries.

See [Build Provenance & Dependency Evidence](docs/BUILD-PROVENANCE.md) for the format and operational details.

## Architecture and research index

Start with the [Concept Index](docs/CONCEPT-INDEX.md), then review:

- [Architecture](docs/ARCHITECTURE.md)
- [Formal Model and Hash Formulas](docs/FORMAL-MODEL.md)
- [Build Provenance & Dependency Evidence](docs/BUILD-PROVENANCE.md)
- [Security & Supply Chain Verification](docs/SECURITY-SUPPLY-CHAIN.md)
- [Signed Security Evidence](docs/SIGNED-SECURITY-EVIDENCE.md)
- [Local Package Artifact Integrity](docs/ARTIFACT-INTEGRITY.md)
- [Cross-Manager Local Artifact Integrity](docs/CROSS-MANAGER-ARTIFACT-INTEGRITY.md)
- [Archive Structural Audit](docs/ARCHIVE-AUDIT.md)
- [Cryptographic Trust Layer](docs/CRYPTOGRAPHIC-TRUST.md)
- [Evidence Model](docs/EVIDENCE_MODEL.md)
- [Threat Model](docs/THREAT_MODEL.md)
- [Verification Principles](docs/VERIFICATION_PRINCIPLES.md)
- [Research Methodology](docs/RESEARCH_METHODOLOGY.md)
- [Bug Register and Fixes](docs/BUG-LOG.md)
- [Roadmap](docs/ROADMAP.md)
- [References](docs/REFERENCES.md)

## Security boundaries and non-claims

A valid Ed25519 signature proves that the signed bytes were signed by the private key corresponding to the supplied public key. It does not prove that the signer is a particular person, that the source is safe, that the claims are truthful, that a build was honestly executed, or that a deployment is running the inspected artifact.

The local trust store is not cryptographically signed or synchronized. It cannot defend against a privileged local attacker who can rewrite the store or verifier environment. Revocation is local to one trust-store file.

V0.4 provenance is unsigned. The recorder runs a caller-supplied command locally through the host shell; it is not a sandbox or trusted build platform. It captures only an allowlist of environment fields, supports resolved npm package data from lockfile v2/v3, and hashes only explicitly selected artifact paths. It does not verify package registry authenticity or prove every downloaded dependency is represented. The v0.7 local policy audit adds limited lockfile metadata checks and exact-version offline advisory matching, but does not verify tarball bytes, interpret SPDX license expressions, or guarantee current vulnerability coverage.

Filesystem collection is not a race-free snapshot. There is no build sandboxing, transparency log, remote trust service, reproducible-build comparison, full toolchain capture, or provenance signature. See the [Threat Model](docs/THREAT_MODEL.md) and [Build Provenance specification](docs/BUILD-PROVENANCE.md).

## Compatibility

The unsigned verifier continues to accept legacy v0.1 vsa-attestation/v1 format. The v0.2 signer signs only the stricter vsa-attestation/v2 source format. V0.4 build provenance uses a separate versioned schema and does not alter the signed source-attestation format. The declared runtime minimum is Node.js 22; the CI matrix tests Node.js 22, 24 and 26.

## Research roadmap

| Milestone | Scope | Status |
|---|---|---|
| v0.1 | Deterministic SHA-256 source inventory | Completed prototype |
| v0.2 | Ed25519 signatures, key fingerprints, explicit trust anchor, strict schema | Implemented |
| v0.3 | Local trust store, key registration and revocation | Implemented |
| v0.4 | Build invocation, materials, artifacts, npm dependency evidence and SBOM adapters | Implemented prototype |
| v0.5 | Streaming artifact hashing and deterministic comparison of independent build records | Implemented prototype |
| v0.6 | Declarative architecture policy and dependency graph verification | Implemented prototype |
| v0.7 | Security and software supply-chain verification | Implemented prototype |
| v0.8 | Multi-manager dependency intelligence, local artifact integrity and archive structural audit | In progress |
| v1.0 | Portable independent verifier, conformance suite, audited format specification | Planned |

## Research principles

1. No AI-provider dependency in the core verification engine.
2. No network dependency for local attestation or verification.
3. Deterministic outputs where the input model permits it.
4. Fail-closed behavior for security-critical verification decisions.
5. Explicit trust roots, threat assumptions, and evidence boundaries.
6. Reproducible experiments, negative tests, and documented limitations.
7. Preserve third-party source provenance, attribution, hashes, and licenses.

## Terminology

The acronym VSA is also used by SLSA for Verification Summary Attestation. This project uses VSA to mean Verifiable Software Architecture. These are distinct terms. The project does not claim ownership of the acronym or compatibility with the SLSA VSA predicate unless explicitly implemented and tested.

## Licensing

- Source code: [Apache License 2.0](LICENSE).
- Project documentation and research prose: [Creative Commons Attribution 4.0 International](DOCUMENTATION-LICENSE).
- Third-party materials retain their original licenses and notices.

Copyright © 2026 Arifi Razzaq. See [NOTICE](NOTICE).


## Independent verification & conformance

VSA now includes a standalone verifier for signed security-report evidence. It is intentionally isolated from the production implementation and can verify a copied envelope using only the envelope and an independently trusted public key:

\`\`\`sh
node tools/independent-verifier/verify-signed-security-report.js \\
  --envelope evidence.json \\
  --public-key trusted-public.pem
\`\`\`

Add \`--report path/to/security-report.json\` to also compare the current external report bytes with the signed digest. See [Independent Verification & Conformance Suite](docs/INDEPENDENT-VERIFICATION.md), the [JSON Schema](schemas/vsa-signed-security-report-v1.schema.json), and [test vectors](test-vectors/signed-security-report-v1.json). Run \`npm run verify:independent -- --envelope ... --public-key ...\` for the standalone verifier, or \`npm test\` for cross-implementation and tamper tests.
