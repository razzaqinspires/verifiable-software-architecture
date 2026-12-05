# Architecture Policy Engine (v0.6)

The engine evaluates module boundaries and dependency constraints against a local JavaScript/TypeScript source tree.

## Policy

The root policy file uses vsa-architecture-policy/v1. sourceRoots selects directories. modules maps files to module IDs using exact paths or directory patterns ending in /** and can declare external dependency allowlists. rules declares directed module edges with allow or forbid effects. forbiddenDependencies declares package/builtin patterns with stable rule IDs.

See vsa.architecture.json for a working policy.

## CLI

    node src/cli.js architecture-check .
    node src/cli.js architecture-check . --policy vsa.architecture.json --out .vsa/architecture-report.json

The report uses vsa-architecture-report/v1. The command exits non-zero when violations are found or policy evaluation fails.

## Analysis

The scanner recognizes literal ES imports, re-export-from declarations, literal require() and literal dynamic import() expressions. Relative imports resolve against known files using common JS/TS extensions and index files. Circular dependencies are detected with strongly connected components. Violations include stable rule IDs.

## Limitations

This is lexical static analysis, not a full parser, compiler or runtime tracer. Computed imports, template-string imports, TypeScript path aliases, package export maps, conditional exports, runtime module loading and semantic type dependencies are not resolved. Regex extraction may be affected by unusual syntax, strings and comments. A clean report only means no violation was found in the subset recognized. Unassigned files are reported separately, not violations by default. Symlinked scan entries are rejected. No network access or third-party runtime dependency is required.
