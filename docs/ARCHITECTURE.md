# Architecture

## Current v0.1 pipeline

```mermaid
flowchart TD
    A[Project directory] --> B[Filesystem traversal]
    B --> C[Path normalization and exclusions]
    C --> D[Regular-file content reads]
    D --> E[SHA-256 per-file digest]
    E --> F[Deterministic sorted inventory]
    F --> G[Aggregate root digest]
    G --> H[JSON attestation]
    H --> I[Independent verification]
    I --> J{Inventory matches?}
    J -->|Yes| K[PASS]
    J -->|No| L[FAIL with differences]
```

## Components
- CLI: command parsing and user-facing result.
- Core: traversal, inventory normalization, hashing, comparison.
- Evidence writer: serializes inventory and root digest.
- Verifier: recomputes the current inventory and compares it to supplied evidence.

## Constraints
Node.js built-in APIs only. `.vsa`, `.git`, and `node_modules` are excluded by default. Symbolic links are rejected in v0.1. Evidence is unsigned JSON. File contents are read into memory; streaming and race-resistant snapshots are not implemented.

## Planned architecture
Separate collectors, canonicalizers, evidence envelopes, cryptographic signers, trust stores, policy evaluators, and independent verifiers. Each stage should emit versioned, typed evidence with explicit input and output digests.
