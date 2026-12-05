# Research Methodology

VSA is developed as a falsifiable engineering research prototype. Each release states the claim being tested, the evidence emitted, the verifier's trust assumptions, negative cases, and known limitations.

## Experimental cycle

1. Define a narrowly scoped integrity claim.
2. Specify its input model, canonical representation, digest/signature construction, and trust assumptions.
3. Implement the collector and verifier independently enough that verification recomputes evidence rather than trusting cached output.
4. Add positive, negative, malformed-input, and mutation tests.
5. Record implementation gaps and known attacks or assumptions.
6. Publish versioned formats and update interoperability references.

## v0.2 experiment

**Hypothesis:** a project inventory can be bound to an Ed25519 signing key and verified independently, provided that the verifier has an authenticated public-key trust anchor.

**Method:** create a v2 source attestation, validate its schema and root digest, canonicalize its payload, sign domain-separated bytes, then verify the signature and recompute the current tree with an operator-supplied public key.

**Positive controls:** correct key and unchanged source must pass.

**Negative controls:** wrong trusted key, modified payload, malformed entries, and changed source must fail.

**Acceptance condition:** all positive and negative controls behave as specified, with automated tests passing.

## Reproducibility

The implementation uses Node.js built-in APIs and declares Node.js 22 or newer. CI tests Node.js 22 and 24. No runtime package dependencies are declared. Future changes to digest specifications, canonical encoding, or evidence schemas require version identifiers and test-vector updates.
