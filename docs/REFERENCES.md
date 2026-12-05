# Research References

These references inform algorithms, key encoding, build-provenance concepts, or SBOM interoperability. Referencing a standard does not imply conformance.

1. **RFC 8032 — Edwards-Curve Digital Signature Algorithm (EdDSA).** Defines Ed25519 and Ed448 schemes and test vectors. https://www.rfc-editor.org/rfc/rfc8032
2. **RFC 8410 — Algorithm Identifiers for Ed25519, Ed448, X25519, and X448.** Defines SPKI and PKCS#8 algorithm identifiers and encodings. https://www.rfc-editor.org/rfc/rfc8410
3. **Node.js Crypto API.** Documents Ed25519 key-pair generation and signing/verification primitives used by the implementation. https://nodejs.org/api/crypto.html
4. **RFC 8785 — JSON Canonicalization Scheme (JCS).** VSA's constrained canonical JSON profile is not claimed to implement the complete standard. https://www.rfc-editor.org/rfc/rfc8785
5. **SLSA Build Provenance v1.2.** Concepts for describing where, when and how software artifacts were produced. VSA v0.4 is not a SLSA predicate and does not claim a SLSA build level. https://slsa.dev/spec/v1.2/build-provenance
6. **in-toto Attestation Framework.** Framework for expressing and verifying software supply-chain attestations. VSA v0.4 is not an in-toto Statement. https://github.com/in-toto/attestation
7. **SPDX 2.3 Specification.** Software package data exchange and license metadata format. https://spdx.github.io/spdx-spec/v2.3/
8. **CycloneDX 1.5 Specification.** Bill of Materials standard and schema. https://cyclonedx.org/specification/overview/
9. **Reproducible Builds.** Concepts and methods for producing bit-for-bit reproducible builds. https://reproducible-builds.org/

## VSA scope note

VSA v0.2/v0.3 uses Node.js cryptographic primitives and project-defined source-evidence formats. V0.4 adds a project-defined provenance format and initial SBOM adapters. The repository is not certified against SLSA, in-toto, SPDX, CycloneDX, RFC 8785, or any formal conformance suite. Interoperability requires explicit mappings, external schema validation, test vectors and independent tests.
