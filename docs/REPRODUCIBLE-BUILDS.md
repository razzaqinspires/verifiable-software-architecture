# Reproducible Build & Deterministic Artifact Verification (v0.5)

## Purpose

VSA v0.5 adds deterministic comparison for two independently recorded build runs and streaming SHA-256 artifact measurement. It answers a constrained question: do two build records describe the same declared source materials, command, dependency evidence and allowlisted environment, and do they contain exactly the same artifact paths, sizes and digests?

The feature does not automatically execute two builds. The operator must create two independent provenance records, preferably from clean worktrees or isolated directories with equivalent source inputs and toolchains.

## Workflow

1. Create a clean checkout or isolated working directory for build A.
2. Run record-build and save evidence as .vsa/build-a.json.
3. Create a second clean checkout or isolated working directory for build B.
4. Run the same command and collect the same relative artifact paths, saving evidence as .vsa/build-b.json.
5. Make both records available in one comparison project under .vsa/.
6. Run compare-builds and inspect every check and artifact difference.

Example record commands, run independently in respective clean worktrees:

    node src/cli.js record-build . --command "npm run build" --artifact dist --out .vsa/build-a.json

    node src/cli.js record-build . --command "npm run build" --artifact dist --out .vsa/build-b.json

After both evidence files are available:

    node src/cli.js compare-builds . --left .vsa/build-a.json --right .vsa/build-b.json --out .vsa/build-comparison.json

The command exits zero only when both builds succeeded and every declared comparison check matches. Otherwise it exits non-zero and lists changed, missing or added artifact paths.

## Comparison checks

| Check | Required equality |
|---|---|
| bothBuildsSucceeded | Both original recorder outcomes are successful |
| sameCommand | Exact command strings match |
| sameMaterials | Material inventory digests match |
| sameDependencies | Canonical dependency evidence matches |
| sameEnvironment | Allowlisted Node.js version, platform and architecture match |
| sameArtifacts | Complete artifact inventories match by path, byte size and SHA-256 |

The comparison evidence uses vsa-build-comparison/v1. It records SHA-256 digests of the exact input provenance file bytes, both artifact-set digests, check results and final decision.

## Artifact-set hash

    A_digest = SHA256(
      UTF8("VSA-ARTIFACTS-SHA256-V1") || 0x00 ||
      UTF8(CanonicalJSON(A))
    )

Each entry contains normalized relative path, byte size and SHA-256 file digest. Path and size are part of the aggregate, so renaming or truncating a file changes the artifact-set digest.

## Streaming artifact measurement

Artifact files are hashed incrementally through an opened file handle. Where supported, the implementation requests no-follow opening, compares the opened file identity with the prior filesystem observation, and checks file size and timestamps after reading. This avoids loading each artifact completely into memory and detects several common concurrent-mutation cases.

This does not provide a filesystem snapshot or defeat every hostile concurrent filesystem race. Source/material snapshot hashing still uses the existing buffered collector in v0.5.

## Interpreting a match

A positive comparison is evidence that the two recorded runs agree on the fields VSA measures. It is useful for detecting output drift, hidden build inputs that alter artifacts, or inconsistent toolchain declarations.

A match does not prove:
- that either provenance record is authentic (v0.4 provenance remains unsigned);
- that the build directories were actually isolated or clean;
- that all environment, compiler, OS, locale, clock, network and external service inputs were captured;
- that the build is hermetic or reproducible on every machine;
- that the command itself is trustworthy;
- that every possible output was selected for collection.

Use clean worktrees, pinned toolchains and dependency installation from a trusted lockfile. Preserve both original provenance files and the comparison output as separate evidence.

## v0.5 scope boundaries

Implemented: streaming artifact hashing, deterministic inventory comparison, explicit comparison checks, input-record digest binding, artifact-set digest and positive/negative tests.

Deferred: automated dual-build orchestration, container/worktree management, hermetic execution, environment normalization, nondeterminism diagnosis, archive timestamp normalization, compiler/toolchain fingerprinting, streaming source-material snapshots and provenance signing.
