# Evidence Model

## v0.2 source attestation (vsa-attestation/v2)

Contains the format identifier, hash specification, algorithm, subject root, local creation timestamp, file count, aggregate tree digest, and sorted entries containing relative path, SHA-256 digest and byte size.

## v0.2 signed envelope (vsa-signed-attestation/v1)

Contains the signed source payload and detached Ed25519 signature metadata: signature specification, algorithm, public-key fingerprint, Base64 encoding and signature value.

The signature binds the entire source payload. The payload binds the included source-file inventory. The key fingerprint binds the envelope's key identifier to the public key explicitly supplied by the verifier.

## v0.4 build provenance (vsa-build-provenance/v1)

Contains:
- Builder identity and local creation timestamp.
- Executed command text, project-relative working directory, start/finish timestamps, exit code and process signal.
- Allowlisted Node.js version, platform and architecture.
- Pre-build material entries and a domain-separated materials digest.
- npm dependency declaration records and npm package-lock v2/v3 resolved package metadata, including manifest/lockfile digests.
- Explicitly requested output artifact paths and per-file SHA-256/byte-size records.
- Artifact collection errors and a derived build-success state.

This record is unsigned. Its timestamps and builder identity are local self-reported values. It is not an in-toto Statement or a SLSA provenance predicate.

## v0.4 SBOM projections

CycloneDX 1.5 and SPDX 2.3 JSON files are generated from resolved npm package-lock records. Observed license strings remain metadata; SPDX license conclusions are NOASSERTION. The initial adapter output has not yet passed official external validators and the SPDX dependency graph is incomplete.

## Evidence relationships

The source signature binds the source payload. The local trust decision selects which public key may verify that signature. The provenance materials digest binds the recorded pre-build entries. Dependency manifest and lockfile hashes are required to match corresponding material entries. Artifact records bind explicitly selected post-build file bytes to their hashes.

## Evidence does not cover

Human authorization, trusted time, a trusted builder service, execution isolation, every environment influence, every dependency downloaded, registry authenticity, complete dependency closure, vulnerability status, legal compliance, implicit output files, release publication, runtime deployment, or reproducible builds.
