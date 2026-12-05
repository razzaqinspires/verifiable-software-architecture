# Threat Model

## Purpose

This document defines security claims and limitations of the experimental VSA v0.4 prototype. It is not a certification, formal security proof, or substitute for an independent audit.

## Assets

Source-file bytes and paths; source-tree attestations; signing private keys; trusted public-key fingerprints; local trust-store state; build invocation records; material and artifact digests; dependency evidence; and SBOM export files.

## Adversaries and failure sources

- Accidental file corruption or modification.
- A local process able to modify project files or evidence files.
- An attacker able to replace both source and an unsigned attestation.
- An attacker able to alter a signed envelope but not the signing key.
- An attacker able to substitute a public key if the verifier does not authenticate its trust anchor.
- A process able to modify files during filesystem traversal or build execution.
- A malicious or compromised signing-key holder.
- A malicious build command or dependency with the caller's local permissions.
- A local attacker able to modify provenance after it is written.
- A compromised package registry, lockfile source, or build host.

## v0.2/v0.3 source-integrity claims

When used with an independently authenticated public key, VSA can verify that a v2 source attestation was signed by the private key corresponding to that key and that the current project inventory matches the signed inventory. The verifier rejects modified payloads, wrong public keys, and source-content drift.

The local trust store preserves an operator's key-registration and revocation decisions for that local store. It does not authenticate itself against a privileged local attacker.

## v0.4 build-provenance claims

The local recorder executes a caller-supplied command and records the command string, project-relative working directory, start/finish timestamps, exit code, signal, an allowlisted environment description, a pre-build material inventory, explicitly selected post-build artifact digests, and constrained npm dependency evidence.

The verifier re-measures the recorded material and artifact paths and checks that the recorded build result was successful. This establishes a local byte-comparison result against the stored record. It does not independently authenticate the record or prove that the host executed the command honestly.

## Explicit non-claims

VSA does not establish a real-world identity, authorization, trusted creation time, safe source code, honest or isolated build execution, dependency authenticity, complete dependency closure, deployed artifact identity, license compliance, vulnerability-free dependencies, or reproducible builds.

A valid signature proves control of a key at signing time, not the truth of the signed claim. V0.4 provenance is unsigned and can be replaced by any actor with write access to the evidence file. The local build process is not a trusted remote builder.

## Implementation limitations

- Key files are plaintext PEM; access mode is best effort and platform dependent.
- No password-encrypted private key, HSM, hardware token, trust-store signature, remote trust registry, or automated key expiration.
- No authenticated key discovery or transparency log.
- No race-free or snapshot-isolated filesystem traversal; files may change while being read.
- Files are read fully into memory; very large-file streaming is not implemented.
- Symbolic links and special filesystem entries are rejected in collected source and artifacts.
- The custom canonical JSON profile is narrower than RFC 8785 and is not claimed to be interoperable with JCS implementations.
- Build commands execute with the caller's permissions through the host shell and inherit the current process environment.
- The provenance record stores the command string. Secrets embedded in arguments can therefore be disclosed.
- Only Node.js runtime version, platform and architecture are recorded; this is not a complete toolchain description.
- Only explicitly selected output paths are hashed; implicit build outputs may be omitted.
- Only npm package-lock v2/v3 resolved dependency records are parsed. Yarn and pnpm lockfiles are unsupported.
- The scanner does not contact registries, prove which packages were downloaded, or inspect installed node_modules.
- License strings are observed metadata; no legal conclusion or license-expression validation is performed.
- CycloneDX and SPDX exports are initial adapters and have not yet passed official external validators.
- No build sandboxing, vulnerability audit, provenance signing, remote attestation, or reproducible-build comparison.

## Operator responsibilities

Authenticate the trusted public-key fingerprint independently. Secure and back up private keys. Run only build commands you trust. Never put secrets in command strings. Review requested artifact paths and dependency warnings. Protect the working directory and .vsa evidence files from unauthorized modification. Treat unexpected signature, source, material or artifact mismatches as hard failures.

## Planned mitigations

Provenance signing and trust semantics, stronger descriptor-based collection and snapshot consistency, streaming hashing, expanded package ecosystems, external SBOM conformance tests, reproducible-build comparison, and an independently maintained verifier.
