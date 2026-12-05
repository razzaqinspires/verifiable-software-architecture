# Build Provenance & Dependency Evidence (v0.4)

## Purpose and assurance boundary

VSA v0.4 adds a local build recorder, source-material inventory, selected artifact hashing, a constrained npm dependency scanner, and SBOM export adapters. The recorder starts the requested command itself and records its exit status. It does not infer that a build happened from a free-form note.

The generated record uses the project-specific format **vsa-build-provenance/v1**. It is not an in-toto Statement and is not a SLSA provenance predicate. The field model is informed by supply-chain provenance concepts, but VSA does not claim a SLSA build level or in-toto conformance.

This is local measurement evidence, not a trusted build service. The shell command, source tree, process environment, filesystem and VSA executable are controlled by the operator or host. A record can be edited or replaced by an attacker who can write to the project. Provenance is not signed by v0.4. The existing source-attestation signature mechanism signs only the source-attestation format; it does not authenticate this provenance record.

## Data flow

Project tree -> pre-build material inventory -> npm dependency scan -> run selected command -> capture result -> hash selected artifact files -> validate and write provenance JSON -> compare current material and artifact inventories during verification -> export dependency evidence to SBOM formats.

## Record schema

| Field | Meaning |
|---|---|
| format | vsa-build-provenance/v1 |
| createdAt | Time when the evidence document was written |
| builder | VSA recorder name and version |
| invocation | Exact command string, project-relative working directory, start/finish timestamps, exit code and signal |
| environment | Allowlisted Node.js version, operating-system platform and CPU architecture |
| materials | Pre-build material inventory and its aggregate digest |
| dependencyEvidence | npm declarations, resolved lockfile packages, lockfile hashes and scanner warnings |
| requestedArtifacts | User-selected file or directory paths to collect after the command |
| artifacts | Per-file SHA-256 and byte size for collected outputs |
| artifactErrors | Missing or uncollectable output evidence |
| buildSucceeded | True only when the process exits zero, is not signalled, and all requested artifacts are collected |

The environment record intentionally excludes the ambient environment-variable map. The process still inherits the caller's environment so ordinary build commands can work; the values are not serialized. The command text itself is persisted, so never place credentials or tokens directly in command arguments.

## Material digest

Each material entry contains a normalized relative path, byte count, and SHA-256 of exact file bytes:

    e_i = (p_i, size_i, SHA256(bytes_i))

Entries are ordered by UTF-8 bytewise path order. The aggregate digest is:

    M = SHA256(D_m || UTF8(CanonicalJSON(entries)))

where D_m is the exact byte sequence VSA-MATERIALS-SHA256-V1 followed by one zero byte. This digest is project-specific and distinct from the source-tree root digest in the v0.2/v0.3 attestation format.

Explicit artifact paths are excluded from the material set before the build runs. The chosen provenance output file is also excluded. This prevents pre-existing or newly generated files in output locations from being mistaken for source inputs. The recorder does not attempt to infer every output a build might generate.

## Dependency evidence

The v0.4 scanner supports:

- package.json declarations from dependencies, devDependencies, optionalDependencies, and peerDependencies.
- npm package-lock.json version 2 and 3 package records, including version, sanitized registry origin, integrity string, observed license text, development flag and optional flag.
- SHA-256 digests for the manifest and lockfile, bound to the material inventory.
- Explicit warnings when a manifest has no lockfile, a lockfile version is unsupported, or a Yarn/pnpm lockfile is detected.

It does not install packages, contact package registries, inspect node_modules, resolve semver ranges independently, audit advisories, validate registry signatures, or prove that the lockfile corresponds to what a build process actually downloaded. The npm lockfile is evidence supplied by the project, not a trusted external source.

## Artifact collection and verification

Artifact arguments may identify regular files or directories. Directory collection is recursive and deterministic. Symbolic links and special filesystem entries are rejected. Every collected artifact is recorded by project-relative path, byte size and SHA-256 digest.

The verify-provenance command compares the complete current material file set (excluding the declared output paths and provenance file) with the recorded material set. It also compares the complete current file set under each selected artifact path with the recorded artifact set. It therefore detects changed, missing and newly added files in those sets. Verification fails when the original build did not succeed, inventory sets differ, a path is not a regular file, or artifact collection fails. It does not re-run the build, compare output reproducibility, prove execution isolation, or detect outputs outside the explicitly selected paths.

## Commands

    # Run a build command and collect dist/ after it completes
    node src/cli.js record-build . --command "npm run build" --artifact dist

    # Collect more than one output location
    node src/cli.js record-build . \
      --command "npm run build" \
      --artifact dist \
      --artifact release/package.tar.gz

    # Re-measure materials and selected artifact file sets
    node src/cli.js verify-provenance .

    # Export from the recorded dependency evidence
    node src/cli.js sbom-cyclonedx .
    node src/cli.js sbom-spdx .

Resolved package URLs are reduced to their scheme and registry origin before export; URL credentials, paths, query strings and fragments are not copied into dependency evidence. The complete package-lock file remains bound through its SHA-256 digest. Provenance output is restricted to the root .vsa/ directory. The command is executed with shell mode enabled and inherits the current environment. Run only commands you trust. Review command, requestedArtifacts, artifactErrors and dependency warnings before distributing evidence. The provenance output path and artifact paths may not overlap.

## SBOM adapters

- CycloneDX export: JSON bomFormat CycloneDX, specVersion 1.5, with resolved npm packages as components and VSA-specific properties for observed lockfile metadata.
- SPDX export: JSON spdxVersion SPDX-2.3, with resolved packages and npm package URLs. SPDX license conclusions and declarations remain NOASSERTION; observed npm license text is preserved as a comment rather than promoted into a legal conclusion.

The exports are initial adapters. They have not been validated against the official CycloneDX or SPDX validators in this release. The SPDX output does not yet include a complete dependency relationship graph. Do not treat the exports as legal compliance findings or a complete SBOM for ecosystems other than supported npm lockfiles.

## Known limitations

- Provenance JSON is unsigned in v0.4 and has no remote trust service or transparency log.
- Build commands run locally through the host shell and can execute arbitrary code with the caller's permissions.
- Build process environment variables are inherited but not recorded; environment capture is an allowlist, not a hermetic build description.
- Only Node.js runtime version, platform and architecture are captured. Compiler, OS package, container image, locale, clock and external service dependencies are not captured.
- npm lockfile v2/v3 is the only resolved dependency source currently parsed.
- License data is observed metadata only; no license expression validation or legal conclusion is made.
- Directory scanning is not an atomic filesystem snapshot and is not race-free against concurrent modification.
- Artifact paths must be selected explicitly; hidden, implicit or network-fetched outputs may be omitted.
- No build sandboxing, automated dual-build orchestration, hermetic reproducibility, or provenance signing is included. See Reproducible Build & Deterministic Artifact Verification (docs/REPRODUCIBLE-BUILDS.md) for the v0.5 comparison workflow.

## Standards research

VSA's record is intentionally project-specific. The design review references:

- SLSA Build Provenance: https://slsa.dev/spec/v1.2/build-provenance
- in-toto Attestation Framework: https://github.com/in-toto/attestation
- CycloneDX: https://cyclonedx.org/specification/overview/
- SPDX 2.3: https://spdx.github.io/spdx-spec/v2.3/

A field-name resemblance is not conformance. Any future compatibility claim requires a defined mapping, schema validation, test vectors, and independent interoperability tests.
