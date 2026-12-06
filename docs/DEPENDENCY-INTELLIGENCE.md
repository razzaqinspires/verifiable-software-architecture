# Dependency Intelligence

VSA v0.8 normalizes dependency evidence from supported npm, pnpm and Yarn lockfiles into a deterministic graph. This parser is a local/offline reader: it does not execute package managers, contact registries, download packages, or establish that an installation actually used the lockfile.

## Supported lockfile formats

| Package manager | Supported format | Graph input |
|---|---|---|
| npm | package-lock v2/v3 | `packages` entries and declared dependency maps |
| pnpm | lockfile v6.0 | `packages` entries |
| pnpm | lockfile v9.0 | project document's `packages` and `snapshots` maps |
| Yarn | Classic v1 | descriptor selectors and package entry dependencies |
| Yarn | Berry v2+ lockfiles with `__metadata` | descriptor selectors and package entry dependencies |

Unknown or malformed formats fail with an error. The pnpm YAML reader intentionally supports the mapping/scalar structures needed for the listed formats; it is not a general-purpose YAML 1.2 implementation. Multi-document pnpm lockfiles are read from the final project document for the package graph. Boot-document dependencies are not included in this milestone.

Yarn lockfiles must positively identify Classic v1 through the canonical `# yarn lockfile v1` header or Berry through an `__metadata` block. Yarn PnP runtime files are not read.

## Normalized graph

The parser emits `vsa-dependency-graph/v1` with a `packageManager` field, sorted package nodes, sorted dependency edges, unresolved edges, and strongly connected dependency cycles. Node paths are stable lockfile-derived identifiers:

- npm: package-lock package paths
- pnpm: `pnpm:<snapshot-key>`
- Yarn: `yarn:<primary-descriptor>`

Edges distinguish runtime, optional, and peer dependencies where the lockfile contains enough evidence. A lockfile selector that cannot be mapped unambiguously is reported as unresolved, not guessed. Local/workspace links are excluded from registry-package dependency edges.

## CLI

```sh
node src/cli.js dependency-intel .
node src/cli.js dependency-intel . --lockfile pnpm-lock.yaml
node src/cli.js dependency-intel . --lockfile yarn.lock
node src/cli.js dependency-intel . --advisories advisories.v2.json
```

When `--lockfile` is omitted, exactly one of `package-lock.json`, `pnpm-lock.yaml`, or `yarn.lock` must exist in the project root. If multiple candidates exist, select one explicitly. The JSON report is written under `.vsa/dependency-intelligence.json` by default. Custom output paths must remain within `.vsa/`.

The optional advisory feed uses VSA's operator-supplied `vsa-advisory-feed/v2` schema. No feed means vulnerability evaluation is `not-evaluated`; this is not a clean vulnerability result.

## Limitations

- This is not a general YAML parser, a package-manager implementation, or a replacement for npm/pnpm/Yarn.
- pnpm v9 boot-document and lockfile format v13 experimental support are not included; v13 is explicitly rejected.
- Yarn Berry protocols and workspace/patch/git sources are not resolved against project workspace manifests; unresolved relationships remain visible.
- SemVer evaluation remains a tested subset, not a drop-in replacement for npm semver.
- Peer placement and peer-set correctness are not fully validated across all package manager versions.
- Lockfile parsing does not verify downloaded tarball bytes, registry authenticity, install scripts, or the actual contents of node_modules.
- Advisory evaluation is only as complete and current as the local advisory feed supplied by the operator.
