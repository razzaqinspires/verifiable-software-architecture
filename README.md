# Verifiable Software Architecture (VSA)

**An independent research engine for verifiable software integrity, provenance, and architecture evidence.**

> **Release:** v0.3.0 — Ed25519 Cryptographic Trust Layer  
> **Maturity:** Experimental research prototype; not production security certification software.

VSA explores how software systems can produce independently checkable evidence about source trees, build inputs, dependencies, artifacts, and architecture constraints. Its core engine uses local Node.js APIs. It does not require an AI provider, hosted verification service, or network access to create and verify evidence.

## What v0.3 implements

- Deterministic source inventory with SHA-256 file digests.
- Length-prefixed, domain-separated aggregate tree digest (`vsa-tree-sha256/v1`).
- Strict attestation schema validation, sorted-path checks, and duplicate-path rejection.
- Ed25519 key-pair generation using Node.js `node:crypto`.
- SHA-256 public-key fingerprint as the signer key identifier.
- Domain-separated signatures over deterministic VSA canonical JSON.
- Signed-attestation envelope and explicit trusted-public-key verification.
- Verification of both signature authenticity and current source-tree content.
- Legacy unsigned v0.1 attestation verification.
- Versioned local trust store with key registration, listing, and revocation.
- Signed verification using an active trust-store entry.
- Public-key fingerprint revalidation on each trust-store read.
- Automated tests and Node.js 22/24 CI matrix.

## Quick start

Requirements: Node.js 22 or newer.

```sh
npm test

# 1. Create a source inventory
node src/cli.js attest .

# 2. Generate an Ed25519 key pair outside the source directory
node src/cli.js keygen . --out "$HOME/.local/share/vsa/keys/project-a"

# 3. Sign the attestation (keep this private key protected)
node src/cli.js sign . --private-key "$HOME/.local/share/vsa/keys/project-a/ed25519-private.pem"

# 4. Register a public key after authenticating its fingerprint out of band, then verify through the trust store
node src/cli.js trust-add . --public-key "$HOME/.local/share/vsa/keys/project-a/ed25519-public.pem" --label "Project A release key" --store "$HOME/.config/vsa/trust-store.json"
node src/cli.js verify-signed . --trust-store "$HOME/.config/vsa/trust-store.json"
```

The default evidence files are written under `.vsa/`, which is excluded from the source inventory and ignored by Git. Key generation refuses to overwrite existing key files. Keep signing keys outside the project where possible. Install the public key into an independently managed trust store through an authenticated process; leaving it beside the signed envelope is not an independent trust decision. Never commit private keys.

## Verification model

A successful signed verification requires both conditions:

1. The Ed25519 signature is valid under the supplied public key, and that key's SHA-256 SPKI fingerprint matches the `keyId` in the envelope.
2. The current source inventory matches the signed payload exactly.

The registered public key is a local trust anchor. VSA does not trust a key merely because it appears in the signed document. Authenticate the fingerprint independently before registration. The local trust store preserves that operator decision; it does not authenticate itself against a privileged local attacker.

## Architecture and research index

- [Local Trust Store](docs/TRUST-STORE.md)

Start with the [Concept Index](docs/CONCEPT-INDEX.md), then review:

- [Architecture](docs/ARCHITECTURE.md)
- [Formal Model and Hash Formulas](docs/FORMAL-MODEL.md)
- [Cryptographic Trust Layer](docs/CRYPTOGRAPHIC-TRUST.md)
- [Evidence Model](docs/EVIDENCE_MODEL.md)
- [Threat Model](docs/THREAT_MODEL.md)
- [Verification Principles](docs/VERIFICATION_PRINCIPLES.md)
- [Research Methodology](docs/RESEARCH_METHODOLOGY.md)
- [Bug Register and Fixes](docs/BUG-LOG.md)
- [Roadmap](docs/ROADMAP.md)
- [References](docs/REFERENCES.md)

## Commands

| Command | Purpose |
|---|---|
| `attest [directory]` | Create an unsigned v0.2 source attestation |
| `verify [directory]` | Verify the source tree against an unsigned attestation; accepts v0.1 and v0.2 |
| `keygen [directory] [--out path]` | Generate an Ed25519 key pair; default output is `.vsa/keys` |
| `sign [directory] --private-key path [--out path]` | Sign a v0.2 attestation |
| `verify-signed [directory] --trusted-key path [--attestation path]` | Verify with an explicitly supplied public key |\n| `verify-signed [directory] --trust-store path` | Verify with an active key registered in a local trust store |\n| `trust-add [directory] --public-key path --label name [--store path]` | Register a key after out-of-band fingerprint authentication |\n| `trust-list [directory] [--store path]` | List active and revoked trust records |\n| `trust-revoke [directory] --key-id fingerprint [--store path]` | Revoke a key in this local trust store |

## Security boundaries

A valid signature proves that the signed bytes were signed by the private key corresponding to the supplied public key. It does **not** prove that the signer is a particular person, that the source is safe, that the claims are truthful, that the build was honestly executed, or that a deployment is running the inspected artifact.

The current implementation does not provide encrypted private-key storage, trust-store signatures or synchronization, automated key expiration, transparency logging, build provenance, dependency trust, race-free filesystem snapshots, or reproducible-build verification. Revocation is local to one trust-store file and does not propagate automatically. Private-key custody and public-key distribution remain operator responsibilities. See the [Threat Model](docs/THREAT_MODEL.md).

## Compatibility

The verifier continues to accept the unsigned `vsa-attestation/v1` format emitted by v0.1. The v0.2 signer intentionally signs only the stricter `vsa-attestation/v2` format. Legacy compatibility is for integrity comparison, not retroactive authentication.

## Research roadmap

| Milestone | Scope | Status |
|---|---|---|
| v0.1 | Deterministic SHA-256 source inventory | Completed prototype |
| v0.2 | Ed25519 signatures, key fingerprints, explicit trust anchor, strict schema | Implemented |
| v0.3 | Local trust store, key registration and revocation | Implemented |
| v0.4 | Build provenance, dependency evidence and SBOM interoperability | Planned |
| v0.5 | Reproducible-build comparison and stronger filesystem snapshot semantics | Planned |
| v0.6 | Declarative architecture constraints and policy evaluation | Planned |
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

The acronym **VSA** is also used by SLSA for **Verification Summary Attestation**. This project uses VSA to mean **Verifiable Software Architecture**. The terms are distinct; this project does not claim ownership of the acronym or compatibility with the SLSA VSA predicate unless explicitly implemented and tested.

## Licensing

- Source code: [Apache License 2.0](LICENSE).
- Project documentation and research prose: [Creative Commons Attribution 4.0 International](DOCUMENTATION-LICENSE).
- Third-party materials retain their original licenses and notices.

Copyright © 2026 Arifi Razzaq. See [NOTICE](NOTICE).
