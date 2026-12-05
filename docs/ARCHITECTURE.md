# Architecture

## 1. Design objective

VSA separates measurement, evidence serialization, signing, trust selection, build capture, dependency collection, artifact hashing and verification. The core uses Node.js built-in APIs and has no runtime external dependencies.

## 2. Source-integrity data flow (v0.2/v0.3)

Project directory -> filesystem collector -> reject symlinks and special files -> normalized relative POSIX paths -> exact file bytes and per-file SHA-256 -> UTF-8 bytewise path sort -> length-prefixed tree root -> vsa-attestation/v2 -> constrained canonical JSON and signature domain prefix -> Ed25519 signature -> signed source evidence envelope.

The verifier validates the envelope and payload, checks the explicitly trusted key fingerprint, verifies the signature, and re-measures the current source tree.

## 3. Source-integrity modules

### Collector
Traverses the project directory and emits regular files as normalized relative POSIX paths. Root-level .git, node_modules and .vsa directories are excluded. Symbolic links and non-regular filesystem entries are rejected.

### Digest engine
Computes SHA-256 for each file and binds path, byte size and digest into a domain-separated root digest. Paths are sorted by UTF-8 byte order rather than locale collation.

### Attestation validator
Checks exact fields, supported format identifiers, timestamps, file counts, normalized paths, unique entries, strict ordering, digest syntax and root-digest consistency.

### Cryptographic signer and trust verifier
Uses Node.js Ed25519 primitives. The public key is fingerprinted as SHA-256 over DER SubjectPublicKeyInfo. Verification requires an independently selected key or an active key registered in the local trust store.

### Trust store
Stores public-key PEM, fingerprint, operator label, registration timestamp, status and optional revocation timestamp. Every read reparses the key and recomputes its fingerprint. Writes use a temporary file followed by rename. The store is not signed or synchronized and cannot defend against a privileged local attacker.

## 4. v0.4 build-provenance data flow

Project tree before build -> deterministic source inventory -> remove user-selected output paths and provenance-output file from the material list -> domain-separated material digest -> scan package.json and npm package-lock.json v2/v3 -> execute caller-supplied shell command -> record start/end times and exit code -> collect explicitly selected output files/directories -> hash every collected artifact -> validate vsa-build-provenance/v1 -> atomically write provenance JSON.

Verification compares the complete current material file set with the recorded material set and compares the complete current file set under each selected artifact path with the recorded artifact set. Success requires the original build to have exited zero, no artifact collection errors, and no added, missing or changed files.

## 5. Provenance modules

### Build recorder
Runs the supplied command through the host system shell with the caller's environment. It records command text, project-relative working directory, timestamps, exit code and signal. It does not serialize the environment-variable map.

### Materials collector
Uses the existing source snapshot collector. It records per-file SHA-256 and byte size and derives a separate materials digest using the VSA canonical JSON profile and a domain prefix. User-selected artifact paths and the provenance output file are excluded from the material inventory.

### Environment capture
Records only Node.js runtime version, platform and architecture. This is an allowlist, not a complete or hermetic toolchain description.

### Dependency scanner
Reads package.json declaration groups and npm package-lock.json v2/v3 package records; resolved URL fields are sanitized to origin only. It binds manifest and lockfile hashes to the source material inventory. Yarn and pnpm lockfiles are reported as unsupported rather than silently treated as resolved dependency evidence.

### Artifact hasher
Recursively measures explicitly selected files or directories after command completion. Symbolic links and special filesystem entries are rejected. Paths, byte counts and SHA-256 digests are stored in deterministic order.

### Provenance validator
Checks exact top-level fields, timestamps, supported environment keys, material entry ordering, aggregate digest consistency, dependency schema, manifest/lockfile bindings, artifact schema and build-success consistency.

### SBOM adapters
CycloneDX 1.5 exports resolved npm packages as components with VSA properties for observed lockfile data. SPDX 2.3 exports resolved npm package records and purls; license conclusions remain NOASSERTION. These adapters have not yet passed official external schema validators.

## 6. CLI and operating model

The CLI is a thin interface over core modules. Verification failure returns a non-zero exit code. The CLI does not fetch keys, contact a remote service, install dependencies, contact package registries or silently trust a key embedded in evidence.

Primary v0.4 commands:
- record-build: execute a supplied command and record build evidence.
- verify-provenance: compare full material and artifact file sets.
- sbom-cyclonedx: emit CycloneDX 1.5 JSON from dependency evidence.
- sbom-spdx: emit SPDX 2.3 JSON from dependency evidence.

## 7. Data boundaries

- Source evidence is stored under .vsa/ by default and excluded from the measured tree.
- Private keys are generated under .vsa/keys/ by default and excluded from Git.
- Public keys may be distributed separately; the verifier requires an explicit trusted-key path or local trust-store entry.
- Build provenance is unsigned in v0.4.
- The build command runs with the caller's permissions and inherited environment; VSA records only an allowlist of environment metadata.
- Third-party package license strings are stored as observed metadata, not legal conclusions.

## 8. Compatibility

The unsigned verifier accepts legacy v0.1 vsa-attestation/v1 records. The v0.2/v0.3 signed source-attestation format remains unchanged. V0.4 build provenance uses a separate schema, vsa-build-provenance/v1.

## 9. v0.5 deterministic comparison flow

Two independently generated v0.4 provenance records -> strict schema validation -> compare build outcome, command, material digest, dependency evidence and allowlisted environment -> compare complete artifact inventories -> compute domain-separated artifact-set digests -> write vsa-build-comparison/v1 with SHA-256 references to both source records.

Artifact hashing uses a streaming file-handle path with no-follow opening where supported and checks file identity and metadata around the read. This reduces memory use for large outputs. Source/material snapshots still use the earlier buffered collector. The comparison does not run builds or create isolation boundaries; clean worktrees or isolated directories remain an operator responsibility.

## 10. Current implementation limits

Filesystem traversal is not a race-free snapshot: a hostile process may change files while they are being read. The implementation reads files into memory. Symlinks and special files are rejected, but full descriptor-relative traversal and snapshot isolation are not implemented.

The build recorder is not a trusted or isolated build platform. It runs a local shell command and cannot independently prove that the host, command, environment or recorded evidence is honest. Only explicitly selected outputs are hashed. npm package-lock v2/v3 is the only resolved dependency source supported. SBOM adapters are initial exports, not yet externally validated. No provenance signing, transparency logging, package registry verification, dependency vulnerability auditing, or reproducible-build comparison is implemented. See [Threat Model](THREAT_MODEL.md) and [Build Provenance](BUILD-PROVENANCE.md).
