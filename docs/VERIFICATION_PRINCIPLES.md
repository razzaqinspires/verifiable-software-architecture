# Verification Principles

1. **Explicit trust:** never trust a public key solely because an evidence file names or contains it.
2. **Fail closed:** unknown formats, extra schema fields, malformed digests, duplicate paths and invalid signatures are rejected.
3. **Separate claims:** signature validity and source-tree equality are distinct checks; both must pass.
4. **Deterministic representation:** paths have a fixed byte order, tree records are length-prefixed, and signed payloads use the documented canonical JSON profile.
5. **No silent downgrade:** a signed verification failure must not be converted into unsigned success.
6. **Versioned formats:** a format or hash-spec change requires a new identifier and migration notes.
7. **Legacy honesty:** legacy v0.1 verification checks content against unsigned evidence and does not authenticate an author.
8. **Bounded claims:** VSA reports only what its evidence and trust assumptions establish.
9. **Build exit state:** a provenance record is unsuccessful when the recorded process exit code is non-zero, a signal terminated it, or artifact collection failed.
10. **Explicit artifacts:** build output claims apply only to the explicitly selected artifact paths that were actually collected and hashed.
11. **Material binding:** npm manifest and lockfile digests must match their corresponding entries in the pre-build material list.
12. **Unsigned provenance honesty:** v0.4 provenance verification confirms recorded byte equality but does not authenticate the provenance author or builder.
13. **SBOM restraint:** observed package license strings are not legal conclusions; unsupported ecosystems and incomplete dependency data must be reported.
14. **No conformance by resemblance:** using terminology or fields inspired by SLSA, in-toto, CycloneDX or SPDX does not establish standards conformance.
