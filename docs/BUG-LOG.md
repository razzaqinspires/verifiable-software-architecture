# Bug Register and Engineering Fixes

This log records issues identified while reviewing the v0.1 implementation and the v0.2 fixes. It is a code-review record, not a claim that all possible defects have been found.

| ID | Finding in v0.1 or design review | v0.2 action | Status |
|---|---|---|---|
| VSA-001 | Aggregate root used delimiter-based text records without explicit field lengths; unusual path characters could make the encoding ambiguous | Replaced new-format root construction with domain separation and uint64 length-prefixed path, size, and digest fields | Fixed in v0.2 |
| VSA-002 | Locale-based path ordering can vary with runtime locale/ICU details | New format sorts normalized UTF-8 path bytes lexicographically | Fixed in v0.2 |
| VSA-003 | Attestation verifier did not strictly validate exact fields, duplicate paths, ordering, or recompute the declared root from the supplied entries | Added exact schema checks, normalized path validation, duplicate rejection, strict ordering, and internal root recomputation | Fixed in v0.2 |
| VSA-004 | Unsigned attestation could be replaced together with the source tree and then appear internally consistent | Added signed envelope with Ed25519 and an explicit external trust key | Mitigated for v0.2 signed flow |
| VSA-005 | File size semantics were implicit | New attestation records byte length explicitly using Buffer byte count | Fixed in v0.2 |
| VSA-006 | No documented signer identity or trust-selection mechanism | Added SPKI SHA-256 key fingerprint and mandatory trusted-key input | Fixed in v0.2 |
| VSA-007 | Repository `LICENSE` previously contained a reference rather than the full Apache 2.0 text | Replaced with the complete Apache License 2.0 text | Fixed in v0.2 |

## Known open issues

- Filesystem scanning is not atomic. Changes during traversal may yield a mixed-time inventory; stronger descriptor-based collection and snapshot consistency remain open.
- Large files are read fully into memory rather than streamed.
- Private-key encryption and hardware-backed custody are not implemented.
- No trust-store policy, key expiration, key revocation, or rotation metadata is implemented.
- The constrained canonical JSON implementation is a project-specific profile, not a full RFC 8785 implementation.
- The source inventory does not yet include build steps, dependencies, or generated artifacts.

## Test coverage added in v0.2

Automated tests cover deterministic inventory order, byte length, unchanged verification, changed/missing/added paths, malformed duplicate entries, canonical object-key sorting, successful Ed25519 verification, payload-tamper rejection, wrong-key rejection, source drift after signing, and refusal to overwrite an existing key pair. Additional checks verify legacy v0.1 compatibility, newline-containing path names, and symlink rejection.


| ID | Finding | Action | Status |
|---|---|---|---|
| VSA-009 | Repeated manual public-key selection does not persist trust decisions | Added local trust-store registration and active/revoked lifecycle | Implemented |
| VSA-010 | Trust-store key material could be substituted while retaining an old key ID | Recompute SPKI fingerprint on every read | Implemented |
| VSA-011 | Partial trust-store writes could corrupt JSON | Write temporary file then rename | Implemented; filesystem semantics vary |
| VSA-012 | Duplicate key records could make trust selection ambiguous | Reject duplicate fingerprints | Implemented |