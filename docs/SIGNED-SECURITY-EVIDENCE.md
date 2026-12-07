# Signed Security Evidence

VSA can wrap a generated \`vsa-security-report/v1\` report in an Ed25519-signed envelope. This protects the report from undetected modification after signing, provided the verifier obtains the expected public key through an independent trusted channel.

## Key setup

Generate a key pair using the existing keygen command:

\`\`\`sh
node src/cli.js keygen . --out .vsa/keys
\`\`\`

Keep \`.vsa/keys/ed25519-private.pem\` secret and outside source control. Distribute the public key through a separately authenticated channel and verify its SHA-256 fingerprint independently.

## Sign and verify

\`\`\`sh
node src/cli.js security-audit .
node src/cli.js sign-security-report .
node src/cli.js verify-security-report .
\`\`\`

Optional paths can be supplied with \`--report\`, \`--private-key\`, \`--signed-report\`, \`--trusted-key\` and \`--out\`.

The envelope format is \`vsa-signed-security-report/v1\`. Its Ed25519 signature uses a domain-separated canonical JSON payload. The payload includes the report object, its exact original bytes in base64 and the SHA-256 digest of those bytes. Verification checks the embedded bytes/object consistency, signature, public-key fingerprint, and the current report file against the signed digest.

## Trust boundary

The verifier uses an explicitly selected public-key file; it does not automatically consult or update the local trust store. A valid signature proves that the corresponding private key signed the payload, not the real-world identity of its holder. Authenticate the public-key fingerprint out of band. This feature does not sign or authenticate the advisory feed itself, and does not upgrade the underlying audit's coverage or correctness.
