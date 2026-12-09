# Independent Verification & Conformance Suite

## Scope

The standalone verifier in \`tools/independent-verifier/\` is deliberately separate from \`src/\` and imports no VSA implementation module. It uses Node.js built-in cryptography and filesystem APIs only. It verifies the v1 signed security-report envelope, exact embedded report bytes, SHA-256 binding, Ed25519 signature and trusted public-key fingerprint.

## Run

\`\`\`sh
node tools/independent-verifier/verify-signed-security-report.js \\
  --envelope .vsa/signed-security-report.json \\
  --public-key .vsa/keys/ed25519-public.pem \\
  --report .vsa/security-report.json
\`\`\`

The \`--report\` argument is optional. Without it, the verifier validates the signed embedded report and can operate in a separate environment containing only the envelope and independently trusted public key. With it, the verifier additionally checks that the supplied external report bytes match the signed digest.

## Normative signed bytes

\`\`\`text
UTF8("VSA-ED25519-SECURITY-REPORT-V1\\0") || UTF8(CanonicalJSON(payload))
\`\`\`

Canonical JSON recursively sorts object keys using JavaScript UTF-16 code-unit ordering, preserves array order, serializes strings and finite numbers using ECMAScript JSON serialization, rejects non-finite numbers and non-plain objects, and emits no insignificant whitespace. UTF-8 is used without a byte-order mark. The Ed25519 signature is exactly 64 bytes encoded as canonical RFC 4648 base64. \`keyId\` is lowercase hexadecimal SHA-256 over DER SubjectPublicKeyInfo bytes of the Ed25519 public key.

The payload binds the parsed report object and exact report-file bytes (base64 plus SHA-256). The parsed object must be canonically equal to the JSON parsed from those exact bytes. The [JSON Schema](../schemas/vsa-signed-security-report-v1.schema.json) defines the envelope and report structure. Implementations MUST additionally perform byte-consistency, digest, fingerprint and cryptographic checks; JSON Schema alone is not signature verification.

## Conformance vectors

The [vector catalogue](../test-vectors/signed-security-report-v1.json) defines positive and negative cases. Runtime tests create fresh ephemeral keys, so no reusable signing secret is stored in the repository. Cross-implementation tests verify that the production signer is accepted by the standalone verifier and that a separately constructed Ed25519 signature is accepted by the production verifier.

## Portability and trust

The envelope is self-contained with respect to report bytes, but not trust. A verifier must receive the expected public key or fingerprint through an authenticated channel. Copying the envelope and public key to another machine demonstrates portability, not key authenticity. The verifier does not use a local trust store, network service, source checkout or production VSA module.

## Manipulation resistance

The suite checks altered signature bytes, payload fields, embedded report bytes, report digest, format, wrong public keys and changed external report files. Unknown envelope, payload and signature fields are rejected. A valid signature authenticates only the signed bytes relative to the supplied key; it does not establish signer identity, report truthfulness, build honesty, runtime deployment identity, or resistance to a compromised verifier or host.

## Limitations

This milestone specifies and independently verifies only \`vsa-signed-security-report/v1\`. It does not claim conformance to SLSA, in-toto, DSSE, SPDX or CycloneDX signing profiles. The verifier requires Node.js 22+ and does not currently consume the VSA trust-store format or implement revocation distribution.
