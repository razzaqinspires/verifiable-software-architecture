# VSA Concept Index

This index is the navigation map for the research concepts, architecture, logic, mathematical definitions, implementation, and current limitations.

## 1. Core concepts

| Concept | Meaning | Primary reference |
|---|---|---|
| Source inventory | Ordered list of relative paths, file digests, and byte sizes | [Formal Model](FORMAL-MODEL.md) |
| File digest | SHA-256 digest of the exact file bytes | [Formal Model](FORMAL-MODEL.md) |
| Tree root digest | Domain-separated digest binding every path, size, and file digest | [Formal Model](FORMAL-MODEL.md) |
| Attestation | Structured statement about a measured source tree | [Evidence Model](EVIDENCE_MODEL.md) |
| Canonical JSON | Stable serialization of the supported VSA payload | [Cryptographic Trust](CRYPTOGRAPHIC-TRUST.md) |
| Ed25519 signature | Digital signature generated using an Ed25519 private key | [Cryptographic Trust](CRYPTOGRAPHIC-TRUST.md) |
| Key fingerprint | SHA-256 of the DER-encoded SubjectPublicKeyInfo public key | [Cryptographic Trust](CRYPTOGRAPHIC-TRUST.md) |
| Trust anchor | Public key supplied and authenticated independently by the verifier | [Threat Model](THREAT_MODEL.md) |
| Local trust store | Versioned local registry of public keys and revocation states | [Trust Store](TRUST-STORE.md) |
| Key revocation | Local denial of a previously registered key | [Trust Store](TRUST-STORE.md) |
| Signed envelope | Container binding a payload, signature specification, signer key ID, and signature | [Evidence Model](EVIDENCE_MODEL.md) |
| Independent verification | Recompute evidence and validate the signature without relying on the signer process | [Architecture](ARCHITECTURE.md) |

## 2. Architecture map

```mermaid
flowchart TD
    A[Project source tree] --> B[Filesystem collector]
    B --> C[Path normalization and exclusion policy]
    C --> D[Per-file SHA-256]
    D --> E[Deterministic inventory]
    E --> F[Length-prefixed tree digest]
    F --> G[vsa-attestation/v2]
    G --> H[Canonical JSON + domain prefix]
    H --> I[Ed25519 private-key signature]
    I --> J[Signed evidence envelope]
    K[Independently trusted public key] --> L[Key fingerprint comparison]
    J --> L
    L --> M[Ed25519 signature verification]
    M --> N[Recompute current source tree]
    N --> O{Signature and content both valid?}
    O -->|Yes| P[PASS]
    O -->|No| Q[FAIL]
```

See [Architecture](ARCHITECTURE.md) for modules, data flow, boundaries, and component responsibilities.

## 3. Mathematical and logical model

- `H_f = SHA256(file_bytes)` — file identity digest.
- `R = SHA256(D || U64BE(n) || records)` — unambiguous source-tree root.
- `C = UTF8(canonical_json(payload))` — deterministic payload encoding.
- `M = signature_domain || C` — domain-separated signing message.
- `σ = Ed25519.Sign(sk, M)` — detached signature.
- `Verify(pk, M, σ) ∧ TreeMatches(payload, current_tree)` — acceptance condition.

Full notation, encoding rules, and failure behavior are in [Formal Model](FORMAL-MODEL.md) and [Cryptographic Trust](CRYPTOGRAPHIC-TRUST.md).

## 4. Implementation map

- [Local Trust Store](TRUST-STORE.md): schema, lifecycle, and operational policy.

| File | Responsibility |
|---|---|
| `src/core.js` | Collection, hashing, schema validation, key generation, signing, verification |
| `src/cli.js` | Command parsing, outputs, exit status, operational warnings |
| `test/core.test.js` | Determinism, content drift, schema rejection, signature and trust tests |
| `.github/workflows/ci.yml` | Node.js 22/24 syntax and automated test matrix |

## 5. Operational flow

See the command examples in [README](../README.md). Key custody requirements and explicit trust-key handling are explained in [Cryptographic Trust](CRYPTOGRAPHIC-TRUST.md).

## 6. Assurance and limitations

- [Threat Model](THREAT_MODEL.md): claims, adversaries, non-claims, and operational trust.
- [Verification Principles](VERIFICATION_PRINCIPLES.md): fail-closed rules.
- [Bug Register](BUG-LOG.md): defects discovered and resolved.
- [Roadmap](ROADMAP.md): planned engineering milestones.
- [References](REFERENCES.md): primary standards and API documentation.
