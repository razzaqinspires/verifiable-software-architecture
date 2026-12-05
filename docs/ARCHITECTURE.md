# Architecture

## 1. Design objective

VSA separates measurement, evidence serialization, signing, trust selection, and verification. The project aims to make each security claim reproducible and independently inspectable. v0.2 implements source-tree integrity and signed evidence; it does not yet attest a build process or deployment.

## 2. v0.2 data flow

```mermaid
flowchart TD
    A[Project directory] --> B[Collector]
    B --> C[Reject symlinks and special files]
    C --> D[Normalize relative POSIX paths]
    D --> E[Read exact file bytes]
    E --> F[SHA-256 per-file digest]
    F --> G[UTF-8 bytewise path sort]
    G --> H[Length-prefixed tree root]
    H --> I[Attestation v2]
    I --> J[Strict schema and root validation]
    J --> K[Canonical JSON]
    K --> L[Signature domain prefix]
    L --> M[Ed25519 signing]
    M --> N[Signed envelope]
```

Verification is an independent path:

```mermaid
flowchart TD
    A[Signed envelope] --> B[Strict envelope validation]
    C[Operator-provided trusted public key] --> D[SPKI fingerprint]
    B --> E[Compare keyId]
    D --> E
    E --> F[Verify Ed25519 signature]
    F --> G[Validate signed payload schema and root]
    G --> H[Re-scan current directory]
    H --> I[Recompute tree root]
    I --> J{Both checks pass?}
    J -->|Yes| K[VERIFIED]
    J -->|No| L[REJECTED]
```

## 3. Modules

### Collector

Traverses the project directory and emits regular files as normalized relative POSIX paths. Root-level `.git`, `node_modules`, and `.vsa` directories are excluded. Symbolic links and non-regular filesystem entries are rejected rather than followed or silently ignored.

### Digest engine

Computes a SHA-256 digest for each file and binds path, byte size, and digest into a domain-separated root digest. Paths are sorted by UTF-8 byte order rather than locale collation.

### Attestation validator

Checks exact field sets, supported format identifiers, timestamps, file counts, normalized paths, unique entries, strict ordering, digest syntax, and root-digest consistency. It rejects unknown fields to avoid ambiguous security semantics in v0.2.

### Canonical serializer

Serializes supported JSON values with recursively sorted object keys and stable array order. The v0.2 payload schema contains strings, booleans, arrays, objects, and safe integer sizes. This is a VSA-defined constrained canonicalization; it is not a claim of full RFC 8785/JCS compliance.

### Cryptographic signer

Uses Node.js `node:crypto` Ed25519 key generation and signature primitives. The public key is exported as SPKI PEM; private key is exported as PKCS#8 PEM. The signature uses the Ed25519 pure mode exposed by Node.js and signs a domain-prefixed canonical payload.

### Trust verifier

Requires a public-key file supplied explicitly by the operator. It derives the key fingerprint from DER SPKI, compares it to the envelope `keyId`, verifies the signature, then re-measures the current source tree. The envelope's claimed key ID is never itself treated as a trust anchor.

### CLI

The CLI is a thin interface over the core. Verification failure returns a non-zero exit code. The CLI does not fetch keys, contact a remote service, or silently trust a key embedded in evidence.

## 4. Data boundaries

- Source evidence is stored under `.vsa/` by default and excluded from the measured tree.
- Private keys are generated under `.vsa/keys/` by default and are excluded from Git.
- Public keys may be distributed separately; the verifier still requires an explicit trusted-key path.
- A signature covers the complete attestation payload, including its `createdAt`, file inventory, and root digest.

## 5. Compatibility

The unsigned verifier accepts legacy v0.1 `vsa-attestation/v1` records. The v0.2 signer refuses to sign legacy payloads. New records use the length-prefixed v2 digest specification.

## 6. v0.3 local trust-store path

The local trust store records a public-key PEM, SHA-256 SPKI fingerprint, operator label, registration timestamp, status, and optional revocation timestamp. Every read reparses the key and recomputes its fingerprint. The verifier selects only an active entry whose key ID matches the signed envelope. Writes use a temporary file followed by rename. The store is not cryptographically signed or synchronized and cannot defend against a privileged local attacker; operators must protect its permissions and backups. Revocation applies only to that local store.

## 7. Current implementation limits

Filesystem traversal is not a race-free snapshot: a hostile process may change files while they are being read. The implementation reads each file into memory. Symlinks and special files are rejected, but full descriptor-relative traversal and snapshot isolation are not implemented. Key files are unencrypted PEM; file mode restrictions are best effort and platform dependent. See [Threat Model](THREAT_MODEL.md).
