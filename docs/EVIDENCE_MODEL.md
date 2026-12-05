# Evidence Model

## v0.1 inventory
The current evidence contains a deterministic list of included regular files, each represented by a normalized relative path and SHA-256 digest, plus an aggregate root digest.

## Canonicalization requirements
A future stable schema must define schema identifier/version, path encoding and normalization, ordering, exclusions, file types, digest identifiers, serialization, root-digest construction, and error semantics.

## Future signed envelope
The planned v0.2 envelope will bind canonical evidence bytes to an Ed25519 public-key identifier and signature. The verifier will validate the signature against an explicitly configured trust policy. A signature authenticates bytes under a key-management model; it does not prove claim truth.

Unsupported critical schema versions must be rejected rather than silently reinterpreted.
