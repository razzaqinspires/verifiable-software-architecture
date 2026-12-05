# Research Methodology

## Research question
How can a software project produce portable, tamper-evident evidence that allows an independent party to verify selected properties of its source, build, dependencies, artifacts, and architecture?

## Method
1. Define a narrow claim and threat assumptions.
2. Specify evidence model and canonical representation.
3. Implement a minimal reference engine.
4. Create positive, negative, malformed, and adversarial test vectors.
5. Measure correctness, performance, and operational complexity.
6. Compare evidence with relevant open standards.
7. Publish limitations and reproducible experiments.
8. Validate with an independent verifier before making stronger claims.

## Evaluation
Correctness; determinism; completeness; authenticity; portability; performance; robustness; and interoperability.

Every experiment should record commit hash, runtime, OS, commands, fixture hashes, expected and actual outcomes, and limitations. Performance claims must include hardware and methodology.
