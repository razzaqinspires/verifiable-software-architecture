# Cross-Manager Local Artifact Integrity

VSA verifies local tarball bytes referenced by pnpm lockfile v6/v9 package resolutions and Yarn Classic v1 entries. A record is inspected only when its local source is a \`file:\` tarball. SHA-256, SHA-384 and SHA-512 SRI are supported, with the strongest supported digest selected.

## CLI

\`\`\`sh
node src/cli.js cross-artifact-integrity . --lockfile pnpm-lock.yaml
node src/cli.js cross-artifact-integrity . --lockfile yarn.lock
\`\`\`

Evidence is written to \`.vsa/cross-manager-artifact-integrity.json\`. The report binds exact lockfile bytes by SHA-256 and records package reference, measured size, SHA-256 and verification status. The command exits non-zero on any failed local artifact.

## Safety and limits

Hashing uses 64 KiB streaming reads. Lockfiles and artifacts must be regular non-symlink files. Local paths must remain inside the project root. No-follow opening is used where available, and file identity/metadata are checked before and after hashing. Evidence is atomically replaced under \`.vsa/\`.

No package manager is invoked. No downloads, extraction or package scripts are run.

Yarn Berry is excluded: its \`checksum\` field is for the Yarn cache archive and is not interchangeable with registry SRI. pnpm v13 experimental format is excluded. Registry packages, remote tarballs, Git dependencies, workspace directories, installed package trees, archive member paths, package signatures and publisher identity are not verified.

This proves only that the measured local bytes match the lockfile-provided SRI. It does not authenticate the lockfile or package publisher. An attacker able to replace both the artifact and lockfile can create a matching pair. Filesystem checks do not provide an immutable snapshot.
