# Cryptographic Trust Layer

## 1. Purpose

The v0.2 trust layer binds a source attestation to a specific Ed25519 private key and requires a verifier to supply the corresponding trusted public key independently. Cryptographic validity and source integrity are separate checks; both must pass.

## 2. Key formats and identity

VSA uses Node.js `node:crypto` Ed25519 support.

- Private key: PKCS#8 PEM.
- Public key: SubjectPublicKeyInfo (SPKI) PEM.
- Key identifier: SHA-256 of DER-encoded SPKI public key.
- Signature: 64-byte Ed25519 signature, stored as canonical Base64.

The public key's fingerprint is a stable identifier for that exact key. It is not a certificate, identity assertion, certificate authority, or proof of ownership.

## 3. Signing procedure

1. Read `.vsa/attestation.json` or the selected v2 payload.
2. Reject unsupported formats, unknown fields, invalid entries, duplicate paths, unsorted paths, and inconsistent root digests.
3. Load the supplied private key and require its asymmetric key type to be Ed25519.
4. Derive the public key and compute `keyId = SHA256(SPKI_DER(public_key))`.
5. Serialize the payload using the constrained VSA canonical JSON profile.
6. Prefix the canonical bytes with `VSA-ED25519-SIGNATURE-V1` plus a zero byte.
7. Sign the resulting bytes with Ed25519 pure mode.
8. Write a `vsa-signed-attestation/v1` envelope.

## 4. Verification procedure

1. Parse and strictly validate the envelope and v2 payload.
2. Load the public key supplied by the operator using `--trusted-key`.
3. Require the key to be Ed25519 and derive its SPKI fingerprint.
4. Require the fingerprint to match the signed envelope `keyId`.
5. Recreate the domain-prefixed canonical payload bytes and verify the detached signature.
6. Re-scan the current project tree and compare every path, size, digest, count, and root digest with the signed payload.
7. Return success only when both signature and content checks pass.

The public key carried by, referenced by, or inferred from the envelope is not trusted automatically.

## 5. Canonicalization and domain separation

VSA v0.2 defines a constrained deterministic JSON serializer for the exact payload schema. Object keys are recursively sorted; arrays retain order; numbers must be finite (the payload uses safe integer sizes). The project does not claim RFC 8785 compatibility. A future interoperability release must publish normative test vectors and either adopt JCS or specify a fully reviewed canonical encoding.

The signature input begins with a VSA-specific domain string and a zero byte. This makes the signature operation specific to VSA evidence and avoids accidentally treating an identically serialized message from another protocol as the same signed object.

## 6. Key custody rules

- Never commit private keys, including to private repositories.
- Store private keys in an access-controlled location, preferably outside the source tree and outside ordinary backups.
- Keep a separately secured offline backup where key recovery is required.
- Authenticate public-key fingerprints out of band before using them as trust anchors.
- Do not rely on filenames, key IDs, or a key distributed only beside the signed artifact as proof of trust.
- Generate a new key into a distinct output directory when rotating keys; v0.2 refuses to overwrite an existing pair.
- If a signing key is suspected compromised, stop trusting it operationally and distribute a replacement trust anchor through a separately authenticated channel.

The default CLI stores unencrypted PKCS#8 PEM under `.vsa/keys/` with restrictive file creation permissions where the platform supports them. This is a development convenience, not a hardened key vault. A public key left beside the envelope is not independently trusted; copy and authenticate it into a separate trust store before verification. Key encryption, hardware-backed custody, rotation registries, expiration, and revocation are not implemented in v0.2.

## 7. What a valid signature proves

Given a correctly authenticated public key, successful verification indicates that the exact signed payload was signed by the holder of the corresponding private key and that the currently measured tree matches the signed inventory.

It does not prove who controlled the key, whether key custody was secure, whether the signer was authorized, when the signature was created, whether the source is benign, whether the build is reproducible, or whether a deployed artifact corresponds to the source tree.

## 8. Local trust store (v0.3)

V0.3 adds an operator-managed local trust store. Each record binds a key fingerprint to its SPKI public-key PEM, label, registration time, status, and optional revocation time. Every read validates the strict schema, recomputes the fingerprint, and rejects duplicate keys or inconsistent lifecycle fields.

Authenticate a public-key fingerprint out of band before registration. The store preserves an operator trust decision; it does not establish key identity. It is local JSON, not a signed policy database. Protect its file permissions and backups. Revocation applies only to this store and does not propagate to other machines.

Commands: `trust-add`, `trust-list`, `trust-revoke`; signed verification accepts `--trust-store`. Missing, revoked, or envelope-mismatched keys are rejected.

## 9. Failure handling

Malformed schema, unsupported key type, key fingerprint mismatch, invalid Base64, signature failure, and source drift all cause rejection. A verifier must not silently fall back to an unsigned attestation after a signed verification fails.
