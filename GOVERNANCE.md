# Governance

VSA is an independent research and engineering project maintained initially by Arifi Razzaq.

The maintainer is responsible for project direction, releases, security decisions, and acceptance of contributions. Design proposals should be discussed through issues or pull requests when public disclosure is safe.

## Design principles

- Verifiability over unsupported assurance claims.
- Explicit trust assumptions and threat boundaries.
- Open standards and interoperable evidence formats.
- Independent local verification.
- Reproducibility, auditability, and provenance.
- Clear separation between implemented features and planned research.

Changes to evidence schemas, trust roots, signature validation, verification outcomes, or policy evaluation require documented rationale, threat-model analysis, regression and negative tests, and migration notes where needed.

## Release discipline

Every release should update the package version, citation metadata, changelog, roadmap, and format documentation as applicable. A security-sensitive release must state its security assumptions, compatibility behavior, tests performed, and unresolved limitations. Standards compatibility must not be claimed without a conformance test suite.
