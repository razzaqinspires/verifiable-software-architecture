# Formal Model and Hash Formulas

This document defines the v0.2 source-tree measurement, v0.3 trust-store decision, v0.4 build-provenance evidence rules, and v0.5 deterministic build comparison. Byte strings are denoted by || concatenation. U64BE(x) is an unsigned 64-bit big-endian encoding of a non-negative integer.

## 1. File-level digest

For each included regular file f with exact byte sequence B_f:

    H_f = SHA256(B_f)

size_f is the number of bytes in B_f, not the number of Unicode characters in a decoded string.

## 2. Inventory ordering

Each record is e_f = (p_f, size_f, H_f), where p_f is the normalized relative POSIX path encoded as UTF-8. Inventory records are sorted by unsigned bytewise lexicographic order of their UTF-8 path encodings. Duplicate paths are invalid.

## 3. Source-tree root digest

Let D be the exact UTF-8 byte string VSA-TREE-SHA256-V1 followed by one zero byte. Let n be the number of entries. For each ordered entry, let P_f = UTF8(p_f) and Hbytes_f be the 32 raw bytes represented by the lowercase hexadecimal file digest.

    R = SHA256(D || U64BE(n) ||
        CONCAT_f[U64BE(|P_f|) || P_f || U64BE(size_f) || Hbytes_f])

The root includes the entry count, byte length of every path, exact path bytes, byte size and file digest. Explicit length prefixes prevent field-boundary ambiguity.

## 4. Canonical payload bytes and Ed25519 signing

The v0.2 schema is validated before signing. canonicalJson(payload) recursively sorts object member names and preserves array order.

    C = UTF8(CanonicalJSON(payload))
    M = VSA-ED25519-SIGNATURE-V1 || 0x00 || C
    sigma = Ed25519.Sign(sk, M)

The detached signature is exactly 64 bytes and is encoded as canonical Base64. This constrained VSA canonical JSON profile is not claimed to be full RFC 8785/JCS.

## 5. Public-key identifier and source acceptance

The public key is exported in DER SubjectPublicKeyInfo form:

    keyId = SHA256(SPKI_DER(pk))

A signed source verification is accepted if and only if:

    AcceptSource = SchemaValid AND KeyIdMatch AND SignatureValid AND TreeMatch

When a trust store is used, the key must also be a valid active entry in that local trust store.

## 6. Trust-store decision model (v0.3)

For a trust-store entry e:

    Trusted(e) = SchemaValid(e) AND SHA256(SPKI_DER(e.publicKey)) = e.keyId AND e.status = active

For signed evidence s:

    Accept(s,T) = SignatureValid(s,pk_e) AND ContentMatches(s.payload) AND Trusted(e) AND e.keyId = s.signature.keyId

A revoked key is rejected even if its historical signature remains mathematically valid. Revocation changes local authorization state; it does not erase historical signatures or prove when they were created.

## 7. Material inventory digest (v0.4)

Let E be the ordered list of material entries. Each entry contains normalized path, byte size and SHA-256 file digest. Let C_m = UTF8(CanonicalJSON(E)) using the constrained VSA canonical JSON profile. Let D_m be the exact byte string VSA-MATERIALS-SHA256-V1 followed by one zero byte.

    M = SHA256(D_m || C_m)

This value is stored as materials.digest under hash specification vsa-materials-sha256/v1. It is distinct from the v0.2 source-tree digest. Explicitly selected output paths and the provenance document itself are removed from E before the build command starts.

## 8. Build outcome predicate

Let c be the recorded process exit code, s its termination signal, and Q the list of artifact collection errors.

    BuildSucceeded = (c = 0) AND (s = null) AND (|Q| = 0)

A non-zero exit status or artifact collection error makes the record unsuccessful even if some output files exist.

## 9. Provenance verification predicate

For a recorded inventory X and current inventory Y, InventoryEqual(X,Y) is true only when both contain exactly the same paths and every corresponding file has equal byte size and SHA-256 digest.

    VerifyProvenance = BuildSucceeded
        AND InventoryEqual(recorded_materials, current_materials)
        AND InventoryEqual(recorded_artifacts, current_artifacts)

Current materials exclude the declared artifact paths and provenance output file. Current artifacts are collected recursively under the explicitly requested paths. This detects changed, missing and newly added files in those sets.

Because v0.4 provenance is unsigned and locally generated, this predicate does not authenticate the recorder, operator, host, time source or build platform.

## 10. Dependency evidence bindings

For the npm manifest and lockfile when present:

    ManifestBound = SHA256(package.json bytes) = materials.entries["package.json"].sha256
    LockfileBound = SHA256(package-lock.json bytes) = materials.entries["package-lock.json"].sha256

The scanner records declarations from package.json and resolved package metadata from npm package-lock v2/v3. Resolved URLs are reduced to scheme and origin before inclusion, omitting userinfo, path, query and fragment. It does not independently resolve dependency ranges or prove what a build downloaded.

## 11. SBOM projection

CycloneDX components and SPDX packages are projections of the resolved npm lockfile records. Observed license strings are metadata only. The SPDX adapter uses NOASSERTION for licenseDeclared and licenseConcluded because the scanner does not validate the legal meaning or completeness of license statements.

Neither adapter's existence establishes schema conformance, completeness, vulnerability status or legal compliance.


## 12. Artifact-set digest (v0.5)

Let A be the UTF-8-bytewise ordered artifact inventory. Each entry contains normalized relative path, byte size and SHA-256 digest. Let D_a be the exact byte string VSA-ARTIFACTS-SHA256-V1 followed by one zero byte.

    A_digest = SHA256(D_a || UTF8(CanonicalJSON(A)))

The artifact-set digest binds the complete ordered list, not merely concatenated file contents. Path and size differences therefore change the digest even when two files contain the same bytes under different names.

## 13. Deterministic build comparison (v0.5)

For independently recorded build records L and R:

    SameMaterials = L.materials.digest = R.materials.digest
    SameCommand = L.invocation.command = R.invocation.command
    SameDependencies = CanonicalJSON(L.dependencyEvidence) = CanonicalJSON(R.dependencyEvidence)
    SameEnvironment = CanonicalJSON(L.environment) = CanonicalJSON(R.environment)
    SameArtifacts = InventoryEqual(L.artifacts, R.artifacts)

    ReproducibleEvidence(L,R) =
        L.buildSucceeded AND R.buildSucceeded
        AND SameMaterials AND SameCommand
        AND SameDependencies AND SameEnvironment
        AND SameArtifacts

The comparison evidence records SHA-256 digests of the exact input provenance bytes and both artifact-set digests. This predicate establishes agreement only across the measured fields. It does not authenticate unsigned provenance, guarantee clean isolation, prove toolchain completeness, or establish universal/hermetic reproducibility.
