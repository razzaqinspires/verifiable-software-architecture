# Archive Structural Audit

VSA can inspect local TAR, TGZ and TAR.GZ archives without extracting them or executing package contents.

## CLI

\`\`\`sh
node src/cli.js archive-audit . --artifact vendor/package.tgz
node src/cli.js archive-audit . --artifact vendor/a.tar --artifact vendor/b.tgz
\`\`\`

The command writes \`.vsa/archive-audit.json\` using the \`vsa-archive-audit/v1\` report format. The report includes the archive SHA-256, compressed size, entry counts and expanded regular-file byte count. Any invalid or unsafe archive causes a non-zero exit.

## Checks

- TAR header checksum validation.
- Two-block end marker and truncated payload detection.
- Absolute path, parent traversal, duplicate member and backslash path rejection.
- Symlink and hardlink target containment checks.
- Rejection of device, FIFO and unsupported special entry types.
- Configurable limits for entry count, individual file size and aggregate expanded file bytes.
- PAX and GNU long-name/link metadata with bounded metadata payloads.
- Regular non-symlink archive files, no-follow opening where supported, and before/after file identity checks.

## Boundaries

VSA does not extract archives, validate package contents semantically, run package scripts, verify signatures, or establish publisher identity. Base-256 numeric fields and unsupported TAR extensions are rejected rather than guessed. The default limits are 100,000 entries, 512 MiB per regular file and 1 GiB aggregate expanded regular-file bytes. These limits reduce resource-exhaustion exposure but do not constitute a complete decompression-bomb defense or a formal TAR implementation.
