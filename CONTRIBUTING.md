# Contributing

Thank you for considering a contribution to Verifiable Software Architecture (VSA).

## Before contributing

- Read the [Concept Index](docs/CONCEPT-INDEX.md), [Architecture](docs/ARCHITECTURE.md), and [Threat Model](docs/THREAT_MODEL.md).
- Check existing issues and discussions before starting substantial work.
- For security vulnerabilities, follow [SECURITY.md](SECURITY.md) rather than opening a public issue.

## Engineering requirements

- Keep the core verifier independent of hosted AI services.
- Prefer Node.js built-ins for core functionality unless a dependency is justified.
- Explain security-sensitive design choices and trust assumptions.
- Add automated tests for new behavior, including negative and malformed-input cases.
- Preserve deterministic behavior where applicable.
- Do not silently change evidence semantics or schema compatibility.
- Document limitations, migration steps, and any new dependencies.
- Never commit secrets, private keys, personal data, or production credentials.

## Pull requests

A pull request should include the problem, design rationale, threat-model impact, tests, compatibility impact, documentation updates, and dependency/license impact. Changes to hash formulas, canonicalization, signature semantics, key identity, or trust policy require test vectors and explicit versioning.

Contributions must be submitted by someone authorized to do so and are distributed under the applicable project license: Apache-2.0 for code and CC BY 4.0 for documentation.
