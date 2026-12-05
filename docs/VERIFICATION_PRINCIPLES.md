# Verification Principles

1. Independent verification: consumers should verify evidence without executing producer code.
2. Explicit trust: trust roots and signer identities must be configured.
3. Claim precision: every PASS identifies exactly what was checked.
4. Fail closed: malformed, missing, unsupported, or unverifiable critical evidence must not produce PASS.
5. Deterministic representation: equivalent inputs should yield equivalent canonical evidence.
6. Separation of concerns: collection, signing, storage, policy evaluation, and verification remain distinct.
7. No security theater: hashes alone do not authenticate evidence; signatures alone do not prove claim truth.
8. Portable evidence: evidence should be exportable and independently inspectable.
9. Auditable evolution: schema and policy changes require tests, versioning, and migration notes.
