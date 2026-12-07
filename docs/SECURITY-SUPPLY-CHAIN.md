# Security & Supply Chain Verification (v0.7)

## Scope

VSA v0.7 evaluates npm lockfile evidence against a local security policy. It checks manifest/lockfile root identity and dependency declaration agreement, package integrity metadata syntax and presence, HTTPS package sources and optional registry host allowlisting, observed license metadata against allow/deny policy, and operator-supplied exact-version vulnerability advisories.

## Run

    node src/cli.js security-audit .
    node src/cli.js security-audit . --policy vsa.security.json --advisories advisories.json

The report is written to .vsa/security-report.json. A blocking finding sets a non-zero process exit code. If no advisory file is supplied, vulnerability evaluation is explicitly marked not-evaluated; a clean policy report is not a claim that dependencies are free of known vulnerabilities.

## Policy

The policy format is vsa-security-policy/v1. requireIntegrity and requireHttps are fail-closed controls. allowedRegistryHosts restricts HTTPS sources when non-empty. allowedLicenses, when non-empty, is an allowlist of exact observed license strings; deniedLicenses blocks exact observed strings. unknownLicense controls missing license metadata as warn or fail. License strings are not parsed as SPDX expressions and are not legal determinations.

## Advisory feed

The offline input format is vsa-advisory-feed/v1. Each record includes a unique id, npm package name, exact affectedVersions, severity and summary. Matching is exact package name plus exact version. This initial implementation does not evaluate semver ranges, OSV range events, aliases, ecosystem-specific package identifiers, or transitive reachability. Operators must obtain, review and refresh advisory data from trusted sources themselves.

## Assurance boundaries

- Integrity checks validate presence and syntax of SRI metadata in package-lock; they do not download tarballs or recompute hashes against package bytes.
- HTTPS and registry-host checks inspect lockfile URLs; they do not authenticate registry operators or prove what was actually downloaded.
- The npm lockfile is an input supplied by the project. Lockfile evidence can be edited by a party able to change the project.
- Only npm package-lock v2/v3 is supported. pnpm and Yarn are not audited.
- License metadata is observed text. Exact-string policy checks do not interpret compound SPDX expressions, exceptions, dual licensing, or legal obligations.
- Advisory matching uses exact versions only and depends entirely on the supplied offline feed. No network query or current-vulnerability guarantee is made.
- This is a research prototype, not a vulnerability scanner certification, legal opinion, malware detector, or complete supply-chain assurance system.


## Signed report evidence

Reports can be signed after audit using the Ed25519 `sign-security-report` command and verified using an independently authenticated public key. See [Signed Security Evidence](SIGNED-SECURITY-EVIDENCE.md). A signature authenticates the signed report bytes to a key, not the key owner's real-world identity.
