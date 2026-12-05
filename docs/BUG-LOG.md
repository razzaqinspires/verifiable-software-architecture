# Bug Register and Engineering Fixes

This register records issues identified during design and implementation reviews. It is not a claim that all possible defects have been found.

## Source integrity and cryptographic trust

| ID | Finding | Action | Status |
|---|---|---|---|
| VSA-001 | Delimiter-based aggregate root could make unusual path boundaries ambiguous | Domain separation and uint64 length-prefixed fields | Fixed in v0.2 |
| VSA-002 | Locale-based path ordering could vary between runtimes | UTF-8 bytewise path ordering | Fixed in v0.2 |
| VSA-003 | Attestation validation lacked exact fields, duplicate checks and root recomputation | Strict schema, normalized paths, ordering and root validation | Fixed in v0.2 |
| VSA-004 | Unsigned source and attestation could be replaced together | Ed25519 signature plus explicit external trust key | Mitigated in signed v0.2 flow |
| VSA-005 | File size semantics were implicit | Record exact byte length | Fixed in v0.2 |
| VSA-006 | Signer key identity had no explicit fingerprint | SHA-256 SPKI key identifier | Fixed in v0.2 |
| VSA-007 | LICENSE contained a reference instead of complete Apache 2.0 text | Added full canonical license text | Fixed |
| VSA-009 | Manual public-key selection did not preserve local trust decisions | Local trust store and key lifecycle | Implemented in v0.3 |
| VSA-010 | Trust-store public key could be substituted while retaining a stale key ID | Recompute SPKI fingerprint on every read | Implemented in v0.3 |
| VSA-011 | Partial trust-store writes could corrupt JSON | Temporary-file write followed by rename | Implemented in v0.3; filesystem semantics vary |
| VSA-012 | Duplicate key records could make trust selection ambiguous | Reject duplicate fingerprints | Implemented in v0.3 |

## Build provenance and dependency evidence

| ID | Finding | Action | Status |
|---|---|---|---|
| VSA-013 | Build claims recorded only as prose would not prove that the CLI executed the command | Recorder spawns the caller-supplied command and captures timestamps, exit code and signal | Implemented in v0.4 |
| VSA-014 | A material digest without per-file evidence would be difficult to inspect or remeasure | Store ordered path, byte size and SHA-256 entries with aggregate digest | Implemented in v0.4 |
| VSA-015 | Output files were not bound to a recorded build | Require explicit artifact paths and hash resulting files | Implemented in v0.4 |
| VSA-016 | Build outputs inside the project could be mistaken for modified source materials | Exclude explicitly selected artifact paths from pre-build material set | Implemented in v0.4 |
| VSA-017 | Recording the full environment-variable map could expose credentials | Record only Node.js version, platform and architecture; do not serialize process.env | Implemented in v0.4 |
| VSA-018 | A manifest-only dependency list would not identify exact locked versions or integrity metadata | Parse npm package-lock v2/v3 and bind manifest/lock hashes to materials | Implemented in v0.4 |
| VSA-019 | Exporting raw license strings as legal conclusions would overstate scanner assurance | Preserve observed license text as metadata; SPDX conclusions remain NOASSERTION | Implemented in v0.4 |
| VSA-020 | Provenance format resemblance could be mistaken for SLSA or in-toto conformance | Use a distinct VSA format ID and document non-conformance | Implemented in v0.4 |

| VSA-022 | Artifact hashing loaded each entire output file into memory | Stream SHA-256 through an opened file handle and check file identity and metadata before/after hashing | Implemented in v0.5; material snapshot hashing still buffers files |
| VSA-023 | Two successful build records could not be compared under one deterministic decision model | Compare exact command, materials, dependency evidence, environment and complete artifact inventories; bind input records by digest | Implemented in v0.5 |

| VSA-024 | Architecture constraints were not mechanically evaluated | Added declarative policy evaluation, dependency graph, forbidden edges, external allowlists, cycle detection and machine-readable report | Implemented prototype in v0.6 |

| VSA-025 | npm lockfile evidence lacked enforceable security policy checks | Added integrity metadata validation, HTTPS/registry policy, license policy and offline exact-version advisory matching | Implemented prototype in v0.7 |
| VSA-026 | Manifest and lockfile dependency declarations could diverge unnoticed | Compare root lockfile identity and dependency groups with package.json | Implemented prototype in v0.7 |

## Known open issues

- Filesystem scanning is not atomic; concurrent writes may produce mixed-time snapshots.
- Material/source snapshot hashing still reads complete files into memory; v0.5 streaming applies to collected build artifacts only.
- Private-key encryption and hardware-backed custody are not implemented.
- Trust-store signatures, synchronization, automated expiration and remote revocation distribution are not implemented.
- V0.4 provenance is unsigned and has no remote trusted builder, transparency log or independent source of time.
- Build commands run through the host shell with the caller's permissions; no sandbox or hermetic environment is provided.
- Environment capture includes only Node.js version, platform and architecture.
- Only npm package-lock v2/v3 resolved dependency records are parsed. Yarn and pnpm lockfiles are reported as unsupported.
- Registry authenticity, vulnerability advisories, dependency download observations and license compliance are not verified.
- Artifact collection is explicit; unlisted or implicit build outputs may be omitted.
- CycloneDX and SPDX adapters have not yet passed official external validators; SPDX dependency relationships are incomplete.
- Reproducible-build comparison and full toolchain capture remain future work.
- The constrained canonical JSON implementation is not a full RFC 8785 implementation.

## Test coverage

The CI suite includes source inventory determinism, byte length, content drift, malformed and duplicate entries, Ed25519 signature checks, trust-store registration and revocation, fingerprint tampering, npm dependency extraction, successful and failing build invocations, material/artifact tampering, SBOM exports and unsafe artifact path rejection.

A passing test suite does not replace a security audit or external SBOM schema validation.
