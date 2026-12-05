# Security Policy

VSA is an experimental research prototype and is not recommended as a sole control for production software supply-chain security.

## Reporting vulnerabilities

Report suspected vulnerabilities privately to the repository owner through GitHub's private vulnerability reporting feature where available. Do not publish secrets, private keys, or exploitable details in public issues.

## Supported scope

The current review scope includes source-tree collection, attestation parsing, canonical serialization, key generation, Ed25519 signing, key fingerprint checks, signature verification, and CLI exit behavior.

## Security assumptions

- The verifier obtains the trusted public key through an independently authenticated channel.
- The signing private key has not been compromised.
- The local machine and Node.js runtime are not malicious.
- The source tree is not being actively modified in a way that defeats the documented best-effort scan model.

## Limitations

See [Threat Model](docs/THREAT_MODEL.md) and [Cryptographic Trust](docs/CRYPTOGRAPHIC-TRUST.md). A successful signature does not certify source safety, build integrity, or deployment identity.
