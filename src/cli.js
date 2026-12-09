#!/usr/bin/env node
import path from 'node:path';
import { access, mkdir, readFile, writeFile } from 'node:fs/promises';
import {
  createAttestation, generateSigningKeyPair, signAttestation, verifyAttestation,
  verifySignedAttestation, addTrustedKey, listTrustedKeys, revokeTrustedKey,
} from './core.js';
import {
  recordBuild, verifyProvenance, compareBuilds, exportCycloneDx, exportSpdx,
} from './provenance.js';
import { verifyArchitecture } from './architecture.js';
import { auditSupplyChain } from './security.js';
import { signSecurityReport, verifySecurityReport } from './signed-security-report.js';
import { verifyLocalPackageArtifacts } from './artifact-integrity.js';
import { verifyCrossManagerArtifacts } from './cross-manager-artifact-integrity.js';
import { auditArchives } from './archive-audit.js';
import { createEvidenceBundle, verifyEvidenceBundle } from './evidence-bundle.js';
import {
  analyzeNpmDependencyGraph, analyzePnpmLockfile, analyzeYarnLockfile, evaluateAdvisories,
} from './dependency-intelligence.js';

const [command, ...args] = process.argv.slice(2);

function parseOptions(values) {
  const positional = [];
  const options = {};
  for (let index = 0; index < values.length; index += 1) {
    const value = values[index];
    if (value.startsWith('--')) {
      const name = value.slice(2);
      const next = values[index + 1];
      if (!next || next.startsWith('--')) throw new Error('Missing value for --' + name);
      if (name === 'artifact' || name === 'evidence') {
        options[name] ??= [];
        options[name].push(next);
      } else {
        if (options[name] !== undefined) throw new Error('Duplicate option: --' + name);
        options[name] = next;
      }
      index += 1;
    } else positional.push(value);
  }
  return { positional, options };
}

function usage() {
  console.log('VSA Engine 0.9.0-dev\n\nCommands:\n' +
    '  dependency-intel [directory] [--lockfile path] [--advisories path] [--out .vsa/dependency-intelligence.json]\n' +
    '  artifact-integrity [directory] [--lockfile package-lock.json] [--out .vsa/artifact-integrity.json]\n' +
    '  cross-artifact-integrity [directory] --lockfile pnpm-lock.yaml|yarn.lock [--out .vsa/cross-manager-artifact-integrity.json]\n' +
    '  bundle-evidence [directory] --evidence .vsa/report.json [--evidence .vsa/other.json] [--out .vsa/evidence-bundle.json]\n' +
    '  verify-evidence-bundle [directory] [--bundle .vsa/evidence-bundle.json]\n' +
    '  attest [directory]\n  verify [directory]\n' +
    '  keygen [directory] [--out .vsa/keys]\n' +
    '  sign [directory] --private-key <path> [--out .vsa/signed-attestation.json]\n' +
    '  verify-signed [directory] (--trusted-key <path> | --trust-store <path>) [--attestation <path>]\n' +
    '  trust-add [directory] --public-key <path> --label <name> [--store <path>]\n' +
    '  trust-list [directory] [--store <path>]\n' +
    '  trust-revoke [directory] --key-id <sha256> [--store <path>]\n' +
    '  record-build [directory] --command <shell-command> --artifact <file-or-directory> [--artifact <path>...]\n' +
    '  verify-provenance [directory] [--provenance .vsa/provenance.json]\n' +
    '  compare-builds [directory] --left .vsa/build-a.json --right .vsa/build-b.json [--out .vsa/comparison.json]\n' +
    '  sbom-cyclonedx [directory] [--provenance .vsa/provenance.json] [--out .vsa/sbom.cdx.json]\n' +
    '  sbom-spdx [directory] [--provenance .vsa/provenance.json] [--out .vsa/sbom.spdx.json]\n  architecture-check [directory] [--policy vsa.architecture.json] [--out .vsa/architecture-report.json]\n' +
    '  security-audit [directory] [--policy vsa.security.json] [--advisories advisories.json] [--out .vsa/security-report.json]\n\n' +
    'Build provenance example:\n' +
    '  node src/cli.js record-build . --command "npm run build" --artifact dist\n' +
    '  node src/cli.js verify-provenance .\n' +
    '  node src/cli.js compare-builds . --left .vsa/build-a.json --right .vsa/build-b.json\n' +
    '  node src/cli.js sbom-cyclonedx .\n' +
    '  node src/cli.js sbom-spdx .\n\n' +
    'Security notes:\n' +
    '  Build commands run through the system shell and inherit the current environment.\n' +
    '  VSA records the command string but never serializes environment variables.\n' +
    '  Do not put credentials or secrets in command text. Review generated evidence before sharing it.\n' +
    '  Dependency graph supports npm package-lock v2/v3, pnpm lockfile v6/v9, Yarn Classic v1 and Yarn Berry metadata lockfiles.\n' +
    '  SBOM exports do not make license-compliance or SLSA/in-toto conformance claims.');
}

function printDifferences(result) {
  for (const [label, values] of [['Changed', result.changed], ['Missing', result.missing], ['Added', result.added]]) {
    if (values.length) console.log(label + ':\n' + values.map((value) => '  - ' + value).join('\n'));
  }
}

try {
  const { positional, options } = parseOptions(args);
  const directory = positional[0] ?? '.';
  const storePath = path.resolve(directory, options.store ?? '.vsa/trust-store.json');
  if (positional.length > 1) throw new Error('Only one directory argument is supported');

  if (command === 'attest') {
    const { attestation, destination } = await createAttestation(directory);
    console.log('Attestation created: ' + destination + '\nFormat: ' + attestation.format + '\nFiles: ' + attestation.fileCount + '\nSHA-256 root: ' + attestation.rootDigest);
  } else if (command === 'verify') {
    const result = await verifyAttestation(directory);
    console.log(result.valid ? 'VERIFICATION PASSED' : 'VERIFICATION FAILED');
    console.log('Format: ' + result.format + '\nExpected: ' + result.expectedRootDigest + '\nActual:   ' + result.actualRootDigest);
    printDifferences(result);
    if (!result.valid) process.exitCode = 1;
  } else if (command === 'keygen') {
    const outputDirectory = path.resolve(directory, options.out ?? '.vsa/keys');
    const result = await generateSigningKeyPair(outputDirectory);
    console.log('Ed25519 key pair created\nPrivate: ' + result.privateKeyPath + '\nPublic:  ' + result.publicKeyPath + '\nKey ID:  ' + result.keyId + '\n\nKeep the private key secret. Back it up offline; do not commit it.');
  } else if (command === 'sign') {
    if (!options['private-key']) throw new Error('sign requires --private-key <path>');
    const result = await signAttestation(directory, path.resolve(directory, options['private-key']), { outputPath: options.out });
    console.log('Signed attestation created: ' + result.destination + '\nEd25519 key ID: ' + result.keyId);
  } else if (command === 'verify-signed') {
    if (!options['trusted-key'] && !options['trust-store']) throw new Error('verify-signed requires --trusted-key or --trust-store');
    if (options['trusted-key'] && options['trust-store']) throw new Error('Choose only one trust source');
    const trustedKeyPath = options['trusted-key'] ? path.resolve(directory, options['trusted-key']) : null;
    const result = await verifySignedAttestation(directory, trustedKeyPath, { attestationPath: options.attestation, trustStorePath: options['trust-store'], keyId: options['key-id'] });
    console.log(result.valid ? 'SIGNED VERIFICATION PASSED' : 'SIGNED VERIFICATION FAILED');
    console.log('Signature: ' + (result.signatureValid ? 'VALID' : 'INVALID') + '\nContent:   ' + (result.contentValid ? 'MATCH' : 'MISMATCH') + '\nKey ID:    ' + result.keyId + '\nExpected:  ' + result.expectedRootDigest + '\nActual:    ' + result.actualRootDigest);
    printDifferences(result);
    if (!result.valid) process.exitCode = 1;
  } else if (command === 'trust-add') {
    if (!options['public-key'] || !options.label) throw new Error('trust-add requires --public-key and --label');
    const result = await addTrustedKey(path.resolve(directory, options['public-key']), storePath, options.label);
    console.log('Trusted key added\nLabel: ' + result.label + '\nKey ID: ' + result.keyId + '\nStore: ' + storePath);
  } else if (command === 'trust-list') {
    const entries = await listTrustedKeys(storePath);
    if (!entries.length) console.log('Trust store is empty');
    for (const entry of entries) console.log(entry.status.toUpperCase() + '  ' + entry.keyId + '  ' + entry.label);
  } else if (command === 'trust-revoke') {
    if (!options['key-id']) throw new Error('trust-revoke requires --key-id');
    const result = await revokeTrustedKey(storePath, options['key-id']);
    console.log('Key revoked: ' + result.keyId + '\nAt: ' + result.revokedAt);
  } else if (command === 'record-build') {
    if (!options.command) throw new Error('record-build requires --command');
    if (!options.artifact?.length) throw new Error('record-build requires at least one --artifact');
    const result = await recordBuild(directory, { command: options.command, artifacts: options.artifact, outputPath: options.out });
    console.log('Build provenance recorded: ' + result.destination);
    console.log('Format: ' + result.record.format + '\nCommand exit code: ' + result.record.invocation.exitCode + '\nMaterials: ' + result.record.materials.entries.length + '\nResolved npm packages: ' + result.record.dependencyEvidence.resolved.length + '\nArtifacts: ' + result.record.artifacts.length);
    for (const warning of result.record.dependencyEvidence.warnings) console.log('Dependency warning: ' + warning);
    for (const error of result.record.artifactErrors) console.log('Artifact error: ' + error);
    if (!result.record.buildSucceeded) process.exitCode = 1;
  } else if (command === 'verify-provenance') {
    const result = await verifyProvenance(directory, options.provenance ?? '.vsa/provenance.json');
    console.log(result.valid ? 'PROVENANCE VERIFICATION PASSED' : 'PROVENANCE VERIFICATION FAILED');
    console.log('Build succeeded: ' + result.buildSucceeded + '\nMaterials checked: ' + result.materialCount + '\nArtifacts checked: ' + result.artifactCount + '\nMaterials digest: ' + result.materialsDigest);
    for (const key of ['changed', 'missing', 'added']) {
      if (result.materials[key].length) console.log('Materials ' + key + ': ' + result.materials[key].join(', '));
      if (result.artifacts[key].length) console.log('Artifacts ' + key + ': ' + result.artifacts[key].join(', '));
    }
    for (const error of result.artifactDiscoveryErrors) console.log('Artifact discovery error: ' + error);
    if (!result.valid) process.exitCode = 1;
  } else if (command === 'compare-builds') {
    if (!options.left || !options.right) throw new Error('compare-builds requires --left and --right provenance paths');
    const result = await compareBuilds(directory, { left: options.left, right: options.right, outputPath: options.out });
    console.log(result.comparison.reproducible ? 'REPRODUCIBLE ARTIFACTS VERIFIED' : 'REPRODUCIBILITY CHECK FAILED');
    for (const [name, passed] of Object.entries(result.comparison.checks)) console.log((passed ? '[PASS] ' : '[FAIL] ') + name);
    for (const key of ['changed', 'missing', 'added']) if (result.comparison.artifactDiff[key].length) console.log('Artifacts ' + key + ': ' + result.comparison.artifactDiff[key].join(', '));
    console.log('Comparison evidence: ' + result.destination);
    if (!result.comparison.reproducible) process.exitCode = 1;
  } else if (command === 'sbom-cyclonedx') {
    const input = path.resolve(directory, options.provenance ?? '.vsa/provenance.json');
    const output = path.resolve(directory, options.out ?? '.vsa/sbom.cdx.json');
    const result = await exportCycloneDx(input, output);
    console.log('CycloneDX SBOM created: ' + result.destination + '\nComponents: ' + result.componentCount);

  } else if (command === 'artifact-integrity') {
    const result = await verifyLocalPackageArtifacts(directory, {
      lockfile: options.lockfile ?? 'package-lock.json',
      out: options.out ?? '.vsa/artifact-integrity.json',
    });
    const summary = result.report.summary;
    console.log(summary.evaluation === 'no-local-artifacts' ? 'NO LOCAL TARBALLS FOUND' : summary.passed ? 'LOCAL ARTIFACT INTEGRITY PASSED' : 'LOCAL ARTIFACT INTEGRITY FAILED');
    console.log('Local artifacts: ' + summary.localArtifacts + '\nVerified: ' + summary.verified + '\nMismatches: ' + summary.mismatch + '\nMissing integrity: ' + summary.missingIntegrity + '\nUnavailable: ' + summary.unavailable + '\nUnsafe paths: ' + summary.unsafePath + '\nOther errors: ' + (summary.malformedIntegrity + summary.unsupportedIntegrity + summary.verificationErrors));
    console.log('Report: ' + result.destination);
    if (!summary.passed) process.exitCode = 1;
  } else if (command === 'cross-artifact-integrity') {
    if (!options.lockfile) throw new Error('cross-artifact-integrity requires --lockfile pnpm-lock.yaml or yarn.lock');
    const result = await verifyCrossManagerArtifacts(directory, { lockfile: options.lockfile, out: options.out });
    const summary = result.report.summary;
    console.log(summary.evaluation === 'no-local-artifacts' ? 'NO LOCAL TARBALLS FOUND' : summary.passed ? 'CROSS-MANAGER ARTIFACT INTEGRITY PASSED' : 'CROSS-MANAGER ARTIFACT INTEGRITY FAILED');
    console.log('Package manager: ' + result.report.packageManager + '\nLocal artifacts: ' + summary.localArtifacts + '\nVerified: ' + summary.verified + '\nMismatches: ' + summary.mismatch + '\nMissing integrity: ' + summary.missingIntegrity + '\nUnavailable: ' + summary.unavailable + '\nUnsafe paths: ' + summary.unsafePath + '\nOther errors: ' + (summary.malformedIntegrity + summary.unsupportedIntegrity + summary.verificationErrors));
    console.log('Report: ' + result.destination);
    if (!summary.passed) process.exitCode = 1;
  } else if (command === 'archive-audit') {
    const result = await auditArchives(directory, options.artifact ?? [], { out: options.out });
    const summary = result.report.summary;
    console.log(summary.passed ? 'ARCHIVE AUDIT PASSED' : 'ARCHIVE AUDIT FAILED');
    console.log('Archives: ' + summary.artifacts + '\\nValid: ' + summary.valid + '\\nFailed: ' + summary.failed);
    for (const item of result.report.artifacts) console.log(item.status.toUpperCase() + ': ' + item.artifact + (item.error ? ' — ' + item.error : ''));
    console.log('Report: ' + result.destination);
    if (!summary.passed) process.exitCode = 1;
  } else if (command === 'dependency-intel') {
    const root = path.resolve(directory);
    const candidates = ['package-lock.json', 'pnpm-lock.yaml', 'yarn.lock'];
    let lockfile = options.lockfile;
    if (!lockfile) {
      const present = [];
      for (const candidate of candidates) {
        try { await access(path.join(root, candidate)); present.push(candidate); } catch {}
      }
      if (present.length === 0) throw new Error('No supported lockfile found (package-lock.json, pnpm-lock.yaml, yarn.lock)');
      if (present.length > 1) throw new Error('Multiple lockfiles found; select one explicitly with --lockfile');
      [lockfile] = present;
    }
    const inputPath = path.resolve(root, lockfile);
    const relativeInput = path.relative(root, inputPath);
    if (!relativeInput || relativeInput === '..' || relativeInput.startsWith('..' + path.sep) || path.isAbsolute(relativeInput)) {
      throw new Error('--lockfile must identify a file inside the selected project directory');
    }
    const source = await readFile(inputPath, 'utf8');
    let graph;
    if (path.basename(inputPath) === 'package-lock.json') {
      graph = analyzeNpmDependencyGraph(JSON.parse(source));
      graph.packageManager = 'npm';
    } else if (path.basename(inputPath) === 'pnpm-lock.yaml') {
      graph = analyzePnpmLockfile(source);
    } else if (path.basename(inputPath) === 'yarn.lock') {
      graph = analyzeYarnLockfile(source);
    } else {
      throw new Error('Unsupported dependency lockfile name: ' + path.basename(inputPath));
    }
    let riskReport = null;
    let advisoryEvidence = { status: 'not-evaluated', reason: 'No operator-supplied advisory feed was provided' };
    if (options.advisories) {
      const feedPath = path.resolve(root, options.advisories);
      const feed = JSON.parse(await readFile(feedPath, 'utf8'));
      riskReport = evaluateAdvisories(graph, feed);
      advisoryEvidence = { status: 'evaluated', matchedFindings: riskReport.summary.findings };
    }
    const report = {
      format: 'vsa-dependency-intelligence-report/v1',
      packageManager: graph.packageManager,
      lockfile: relativeInput.split(path.sep).join('/'),
      summary: graph.summary,
      graph,
      advisoryEvidence,
      riskReport,
    };
    const evidenceRoot = path.resolve(root, '.vsa');
    const destination = path.resolve(root, options.out ?? '.vsa/dependency-intelligence.json');
    const relativeOutput = path.relative(evidenceRoot, destination);
    if (relativeOutput === '..' || relativeOutput.startsWith('..' + path.sep) || path.isAbsolute(relativeOutput)) {
      throw new Error('--out must remain inside the project .vsa evidence directory');
    }
    await mkdir(path.dirname(destination), { recursive: true });
    await writeFile(destination, JSON.stringify(report, null, 2) + '\n', { flag: 'w' });
    console.log('DEPENDENCY INTELLIGENCE COMPLETED');
    console.log('Package manager: ' + graph.packageManager + '\nPackages: ' + graph.summary.packages + '\nEdges: ' + graph.summary.edges + '\nUnresolved: ' + graph.summary.unresolved + '\nCycles: ' + graph.summary.cycles);
    console.log('Advisory evaluation: ' + advisoryEvidence.status);
    console.log('Report: ' + destination);
    if (graph.summary.unresolved > 0 || graph.summary.cycles > 0) process.exitCode = 1;
  } else if (command === 'architecture-check') {
    const result = await verifyArchitecture(directory, options.policy ?? 'vsa.architecture.json', options.out ?? '.vsa/architecture-report.json');
    console.log(result.report.valid ? 'ARCHITECTURE POLICY PASSED' : 'ARCHITECTURE POLICY FAILED');
    console.log('Files: ' + result.report.summary.scannedFiles + '\nDependency edges: ' + result.report.summary.dependencyEdges + '\nViolations: ' + result.report.summary.violations);
    for (const issue of result.report.issues) console.log('[' + issue.ruleId + '] ' + issue.kind + ': ' + (issue.file ?? issue.modules?.join(' -> ') ?? issue.dependency ?? ''));
    console.log('Report: ' + result.destination);
    if (!result.report.valid) process.exitCode = 1;
  } else if (command === 'security-audit') {
    const result = await auditSupplyChain(directory, { policy: options.policy ?? 'vsa.security.json', advisories: options.advisories, out: options.out ?? '.vsa/security-report.json' });
    console.log(result.report.passed ? 'SUPPLY-CHAIN POLICY PASSED' : 'SUPPLY-CHAIN POLICY FAILED');
    console.log('Packages: ' + result.report.summary.packagesScanned + '\nFindings: ' + result.report.summary.findings + '\nBlocking: ' + result.report.summary.blockingFindings);
    console.log('Vulnerability advisories: ' + result.report.advisoryEvidence.status + (result.report.advisoryEvidence.status === 'evaluated' ? ' (' + result.report.advisoryEvidence.matchedFindings + ' matches)' : ' — not checked'));
    for (const finding of result.report.findings) console.log('[' + finding.ruleId + '] ' + finding.kind + ': ' + (finding.package ?? finding.group ?? finding.message ?? ''));
    console.log('Report: ' + result.destination);
    if (!result.report.passed) process.exitCode = 1;
  } else if (command === 'sign-security-report') {
    const result = await signSecurityReport(directory, { report: options.report, privateKey: options['private-key'], out: options.out });
    console.log('SECURITY REPORT SIGNED\\nKey ID: ' + result.keyId + '\\nReport SHA-256: ' + result.reportSha256 + '\\nEnvelope: ' + result.destination);
  } else if (command === 'verify-security-report') {
    const result = await verifySecurityReport(directory, { signedReport: options['signed-report'], report: options.report, trustedKey: options['trusted-key'] });
    console.log(result.valid ? 'SIGNED SECURITY REPORT VERIFIED' : 'SIGNED SECURITY REPORT FAILED');
    console.log('Signature: ' + (result.signatureValid ? 'VALID' : 'INVALID') + '\\nCurrent report: ' + (result.reportMatches ? 'MATCH' : 'MISMATCH') + '\\nKey ID: ' + result.keyId + '\\nReport SHA-256: ' + result.reportSha256);
    if (!result.valid) process.exitCode = 1;
  } else if (command === 'bundle-evidence') {
    const result = await createEvidenceBundle(directory, options.evidence ?? [], { out: options.out });
    console.log('EVIDENCE BUNDLE CREATED');
    console.log('Evidence files: ' + result.bundle.entries.length + '\\nManifest: ' + result.destination);
    for (const entry of result.bundle.entries) console.log(entry.sha256 + '  ' + entry.path + ' (' + entry.format + ')');
  } else if (command === 'verify-evidence-bundle') {
    const result = await verifyEvidenceBundle(directory, { bundle: options.bundle });
    console.log(result.valid ? 'EVIDENCE BUNDLE VERIFIED' : 'EVIDENCE BUNDLE VERIFICATION FAILED');
    console.log('Entries: ' + result.summary.entries + '\\nVerified: ' + result.summary.verified + '\\nChanged: ' + result.summary.mismatch + '\\nMissing: ' + result.summary.missing + '\\nErrors: ' + result.summary.errors);
    for (const entry of result.entries) if (entry.status !== 'verified') console.log('[' + entry.status.toUpperCase() + '] ' + entry.path + (entry.error ? ' — ' + entry.error : ''));
    if (!result.valid) process.exitCode = 1;
  } else if (command === 'sbom-spdx') {
    const input = path.resolve(directory, options.provenance ?? '.vsa/provenance.json');
    const output = path.resolve(directory, options.out ?? '.vsa/sbom.spdx.json');
    const result = await exportSpdx(input, output);
    console.log('SPDX document created: ' + result.destination + '\nPackages: ' + result.componentCount);
  } else if (command === undefined || command === 'help' || command === '--help' || command === '-h') {
    usage();
  } else {
    usage();
    process.exitCode = 2;
  }
} catch (error) {
  console.error('VSA error: ' + error.message);
  process.exitCode = 1;
}
