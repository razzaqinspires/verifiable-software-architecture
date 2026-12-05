# Formal Model and Hash Formulas

This document defines the v0.2 source-tree measurement and signed-evidence acceptance rules. Byte strings are denoted by `||` concatenation. `U64BE(x)` is an unsigned 64-bit big-endian encoding of a non-negative integer.

## 1. File-level digest

For each included regular file `f` with exact byte sequence `B_f`:

\[
H_f = \operatorname{SHA256}(B_f)
\]

`size_f` is the number of bytes in `B_f`, not the number of Unicode characters in a decoded string.

## 2. Inventory ordering

Each record is:

\[
e_f = (p_f, size_f, H_f)
\]

where `p_f` is the normalized relative POSIX path encoded as UTF-8. Inventory records are sorted by the unsigned bytewise lexicographic order of their UTF-8 path encodings. Duplicate paths are invalid.

## 3. Tree-root digest

Let `D` be the exact ASCII/UTF-8 byte string `VSA-TREE-SHA256-V1` followed by one zero byte. Let `n` be the number of entries. For each ordered entry, let `P_f = UTF8(p_f)` and `Hbytes_f` be the 32 raw bytes represented by the lowercase hexadecimal file digest.

\[
R = \operatorname{SHA256}\left(
D \;||\; U64BE(n) \;||\;
\bigparallel_{f=1}^{n}
\left[U64BE(|P_f|) \;||\; P_f \;||\; U64BE(size_f) \;||\; Hbytes_f\right]
\right)
\]

The root includes the entry count, the byte length of every path, the exact path bytes, the byte size, and the file digest. Explicit length prefixes prevent field-boundary ambiguity. The domain tag separates this construction from unrelated SHA-256 uses.

`R` is encoded as 64 lowercase hexadecimal characters in the JSON attestation.

## 4. Canonical payload bytes

The v0.2 schema is validated before signing. `canonicalJson(payload)` recursively sorts object member names and preserves array order; primitive values use JSON string/number/boolean/null encoding. The accepted payload only contains strings, booleans, arrays, objects, and safe integer numbers.

\[
C = UTF8(\operatorname{CanonicalJSON}(payload))
\]

This is the VSA v0.2 canonical JSON profile. It is deliberately narrow and is **not** asserted to implement the full JSON Canonicalization Scheme in RFC 8785.

## 5. Ed25519 signing message

Let `S` be the bytes of `VSA-ED25519-SIGNATURE-V1` followed by one zero byte.

\[
M = S \;||\; C
\]

\[
\sigma = \operatorname{Ed25519.Sign}(sk, M)
\]

The detached signature is exactly 64 bytes and is encoded as canonical Base64 in the envelope.

## 6. Public-key identifier

The public key is exported in DER SubjectPublicKeyInfo form, denoted `SPKI_DER(pk)`.

\[
keyId = \operatorname{SHA256}(SPKI\_DER(pk))
\]

The `keyId` is a 64-character lowercase hexadecimal fingerprint. It identifies the exact public-key encoding; it does not establish trust by itself.

## 7. Acceptance predicate

A signed verification is accepted if and only if all conditions hold:

\[
Accept = SchemaValid \land KeyIdMatch \land SignatureValid \land TreeMatch
\]

where:

- `SchemaValid`: the envelope and v2 payload match the exact supported schema, and the payload root is internally consistent with its inventory.
- `KeyIdMatch`: the fingerprint derived from the operator-supplied trusted public key equals the envelope `keyId`.
- `SignatureValid`: Ed25519 verification succeeds for `M` and `σ` under that trusted public key.
- `TreeMatch`: a fresh inventory of the current directory equals the signed inventory path-for-path, size-for-size, and digest-for-digest.

No partial success is reported as a successful verification. Invalid schema, key mismatch, invalid signature, or content drift rejects the evidence.

## 8. Legacy v0.1 digest

For compatibility only, the verifier can validate the historical v0.1 construction:

\[
R_{legacy} = SHA256(\operatorname{concat}_{p\;locale\;sorted}(H_f \;||\; " " \;||\; size_f \;||\; " " \;||\; p_f \;||\; "\\n"))
\]

This format is unsigned and is not accepted by the v0.2 signing command. It must not be treated as cryptographic authentication.


## 7. Trust-store decision model (v0.3)

For a trust-store entry e:

`Trusted(e) = SchemaValid(e) AND SHA256(SPKI_DER(e.publicKey)) = e.keyId AND e.status = active`

For signed evidence s, acceptance requires:

`Accept(s,T) = SignatureValid(s,pk_e) AND ContentMatches(s.payload) AND Trusted(e) AND e.keyId = s.signature.keyId`

A revoked key is not accepted even if its historical signature remains mathematically valid. Revocation changes local authorization state; it does not erase historical signatures or prove when they were created.