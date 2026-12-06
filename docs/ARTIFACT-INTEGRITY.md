# Local Package Artifact Integrity Verification

VSA's local artifact verifier checks npm package tarballs referenced by `file:` entries in a `package-lock.json` v2/v3. It reads the package-lock's SRI metadata, hashes the actual tarball bytes from disk, and compares the strongest supported SRI algorithm. The verifier does not download artifacts or execute package-manager scripts.

## Command

```sh
node src/cli.js artifact-integrity .
node src/cli.js artifact-integrity . --lockfile package-lock.json
```

The default report is `.vsa/artifact-integrity.json`. The command exits non-zero if any local artifact is mismatched, missing integrity metadata, malformed or unsupported, unavailable, outside the project root, or cannot be safely read.

## Scope and report

Only package records with a `resolved` value beginning with `file:` are scanned. Remote registry, HTTP(S), Git and workspace/link records are not downloaded or treated as local tarballs. The report uses `vsa-artifact-integrity-report/v1`, binds the exact lockfile bytes by SHA-256, and records each local artifact's package identity, relative path, byte length, measured SHA-256, expected SRI value, and status.

Supported verification algorithms are SHA-256, SHA-384 and SHA-512. If multiple supported SRI algorithms are present, VSA checks the strongest available algorithm. SHA-1-only and unknown algorithms are reported as unsupported; they are not silently accepted. Missing SRI metadata is a failure even though VSA still measures and records the local file's SHA-256.

## Filesystem safety

The verifier requires the lockfile and artifacts to be regular non-symlink files. It rejects paths that lexically or through resolved symlinks escape the project root, uses no-follow file opening where the platform supports it, and compares file identity and metadata before and after hashing. Hashing is streamed in bounded 64 KiB chunks.

These checks reduce common path and concurrent-modification risks but do not provide a kernel-enforced immutable filesystem snapshot. A privileged attacker able to mutate parent directories or filesystem state concurrently may exceed these guarantees. This feature does not establish publisher identity, package safety, or trustworthiness of the lockfile itself. If an attacker can replace both a package tarball and its lockfile integrity value, a matching result is possible. It verifies bytes against the recorded local expectation, not whether the package was benign when selected.

## Limitations

- npm package-lock v2/v3 only; pnpm and Yarn local artifact verification are not implemented here.
- Only `file:` tarball references are inspected; remote tarballs are intentionally not fetched.
- Git dependencies, directories, workspace links, bundled package contents and installed `node_modules` trees are not verified.
- SHA-1-only SRI metadata is not accepted by this verifier.
- No archive extraction, tar member validation, package signature validation, or publisher provenance authentication is performed.
