# Research References

These references inform the algorithms, key encoding, or future interoperability work. Referencing a standard does not imply conformance with it.

1. **RFC 8032 — Edwards-Curve Digital Signature Algorithm (EdDSA).** Defines Ed25519 and Ed448 signature schemes and test vectors. https://www.rfc-editor.org/rfc/rfc8032
2. **RFC 8410 — Algorithm Identifiers for Ed25519, Ed448, X25519, and X448.** Defines SPKI and PKCS#8 algorithm identifiers and encodings. https://www.rfc-editor.org/rfc/rfc8410
3. **Node.js v22 Crypto API.** Documents Ed25519 key-pair generation and `sign`/`verify` behavior used by the implementation. https://nodejs.org/download/release/v22.17.0/docs/api/crypto.html
4. **RFC 8785 — JSON Canonicalization Scheme (JCS).** A standard canonical JSON profile; VSA v0.2 does not claim full RFC 8785 conformance. https://www.rfc-editor.org/rfc/rfc8785
5. **SLSA.** Supply-chain Levels for Software Artifacts; relevant future provenance concepts. https://slsa.dev/
6. **in-toto.** Framework for securing the integrity of software supply-chain steps. https://in-toto.io/
7. **SPDX.** Software package data exchange and license identification. https://spdx.dev/
8. **CycloneDX.** Bill of Materials standard and tooling ecosystem. https://cyclonedx.org/
9. **Reproducible Builds.** Concepts and methods for producing bit-for-bit reproducible builds. https://reproducible-builds.org/

## VSA scope note

VSA v0.2 uses Node.js crypto primitives and project-defined evidence formats. It is not certified against SLSA, in-toto, SPDX, CycloneDX, RFC 8785, or any formal conformance suite. Interoperability requires explicit format mappings and tests.
