# Verifiable Software Architecture (VSA)

**An independent research project for evidence-based software integrity, provenance, and architecture verification.**

> **Status:** Research prototype — v0.1.0  
> **Maturity:** Experimental; not production security software.

VSA explores how software systems can produce independently checkable evidence about source trees, build inputs, dependencies, artifacts, and architecture-level constraints.

The initial implementation is a dependency-free Node.js engine that creates a deterministic SHA-256 inventory of regular files and detects additions, removals, and modifications.

## Project goals

- Make software integrity claims inspectable and reproducible.
- Bind source, build, dependency, and artifact evidence into verifiable records.
- Keep verification possible without hosted AI services or proprietary cloud.
- Prefer open formats and documented interoperability.
- State explicitly what each proof establishes—and what it does not.

## Current implementation

- Deterministic source-file inventory.
- SHA-256 file digests and aggregate root digest.
- Detection of added, missing, and modified files.
- JSON attestation output.
- CLI and automated tests.
- GitHub Actions CI workflow.

## Quick start

Requirements: Node.js 22 or newer.

```sh
npm test
node src/cli.js attest .
node src/cli.js verify .
```

Evidence is written to `.vsa/attestation.json`. The `.vsa`, `.git`, and `node_modules` directories are excluded from the source snapshot by default.

## Important security boundary

The v0.1 attestation is **unsigned**. It detects content changes relative to an available attestation, but it does not authenticate the author or protect against an attacker who can replace both the project and its attestation. It does not prove source code is safe, that a build was honestly executed, or that a deployed process is running the inspected artifact.

See [Threat Model](docs/THREAT_MODEL.md) and [Security Policy](SECURITY.md).

## Research roadmap

| Milestone | Scope | Status |
|---|---|---|
| v0.1 | Deterministic source integrity inventory | Prototype |
| v0.2 | Ed25519 signatures, key identity, rotation, trust policy | Planned |
| v0.3 | Build provenance and artifact binding | Planned |
| v0.4 | Dependency evidence and SBOM interoperability | Planned |
| v0.5 | Reproducible-build comparison | Planned |
| v0.6 | Declarative architecture and verification policies | Planned |
| v1.0 | Portable independent verifier and conformance suite | Planned |

## Research principles

1. No AI-provider dependency in the core verification engine.
2. No network dependency for local verification.
3. Deterministic outputs where the input model permits it.
4. Fail-closed behavior for security-critical verification decisions.
5. Explicit trust roots, threat assumptions, and evidence boundaries.
6. Reproducible experiments, test vectors, and documented limitations.
7. Preserve third-party source provenance, attribution, hashes, and licenses.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Threat Model](docs/THREAT_MODEL.md)
- [Research Methodology](docs/RESEARCH_METHODOLOGY.md)
- [Evidence Model](docs/EVIDENCE_MODEL.md)
- [Verification Principles](docs/VERIFICATION_PRINCIPLES.md)
- [Roadmap](docs/ROADMAP.md)
- [License Policy](docs/LICENSE_POLICY.md)
- [Research References](docs/REFERENCES.md)
- [Contributing](CONTRIBUTING.md)
- [Security Policy](SECURITY.md)
- [Governance](GOVERNANCE.md)

## Terminology note

The acronym **VSA** is also used by SLSA for **Verification Summary Attestation**. This project uses VSA to mean **Verifiable Software Architecture**. The terms are distinct; this project does not claim ownership of the acronym or compatibility with the SLSA VSA predicate unless explicitly implemented and tested.

## Licensing

- Source code: [Apache License 2.0](LICENSE).
- Project documentation and research prose: [Creative Commons Attribution 4.0 International](DOCUMENTATION-LICENSE).
- Third-party materials retain their original licenses and notices.

Copyright © 2026 Arifi Razzaq. See [NOTICE](NOTICE).
