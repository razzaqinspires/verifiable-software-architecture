# Evidence Integrity Bundle

## Purpose

The Evidence Integrity Bundle groups selected VSA evidence files into one deterministic manifest. Each entry binds the relative path, declared VSA format identifier, exact byte length and SHA-256 digest of the file as read.

The format is `vsa-evidence-bundle/v1`; the digest profile is `vsa-evidence-sha256/v1`.

## CLI

Create a bundle from files already generated under `.vsa/`:

```sh
node src/cli.js bundle-evidence . \
  --evidence .vsa/security-report.json \
  --evidence .vsa/architecture-report.json \
  --evidence .vsa/dependency-intelligence.json
```

Verify the default manifest:

```sh
node src/cli.js verify-evidence-bundle .
```

Use `--bundle .vsa/other-bundle.json` to select another manifest. Use `--out .vsa/release-evidence.json` when creating a manifest at a different path under `.vsa/`.

## Supported evidence identifiers

- `vsa-attestation/v1` and `vsa-attestation/v2`
- `vsa-build-provenance/v1` and `vsa-build-comparison/v1`
- `vsa-architecture-report/v1`
- `vsa-security-report/v1` and `vsa-signed-security-report/v1`
- `vsa-dependency-intelligence-report/v1`
- `vsa-artifact-integrity-report/v1` and `vsa-cross-manager-artifact-integrity/v1`
- `vsa-archive-audit/v1`

The allowlist is intentionally explicit. An unknown or missing `format` identifier is rejected instead of being silently included.

## Verification behavior

For every entry, verification reads the current file and compares its byte size, SHA-256 digest and format identifier with the manifest. Results are classified as `verified`, `mismatch`, `missing` or `error`. The command exits non-zero unless every entry verifies.

Inputs and manifests must be regular non-symlink files below the project's `.vsa/` evidence directory. Input reads use file handles, no-follow opening where supported, file identity checks and before/after metadata comparisons. Manifest output uses a temporary file and atomic rename.

## Security boundary

The bundle is not signed. An attacker who can replace both the manifest and its evidence files can create a new matching set. Distribute the manifest through an independently authenticated channel or sign it using a separately trusted signing mechanism when producer authentication is required.

This command verifies exact bytes and recognized format labels only. It does not re-run provenance, architecture, security, dependency, artifact or archive validators; it does not validate every field in each report; and it does not establish that the report's claims are true. A successful bundle check means only that the selected files match the manifest.

No external runtime dependencies or network access are required.
