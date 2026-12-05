import { lstat, readFile, mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { sha256 } from './core.js';

const POLICY_FORMAT = 'vsa-security-policy/v1';
const ADVISORY_FORMAT = 'vsa-advisory-feed/v1';
const REPORT_FORMAT = 'vsa-security-report/v1';
const GROUPS = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'];
const compareUtf8 = (a, b) => Buffer.compare(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
const SEVERITIES = new Set(['critical', 'high', 'moderate', 'low', 'unknown']);

function exactKeys(value, expected, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error(label + ' must be an object');
  const actual = Object.keys(value).sort(), wanted = [...expected].sort();
  if (actual.length !== wanted.length || actual.some((key, i) => key !== wanted[i])) throw new Error(label + ' has missing or unsupported fields');
}
function nonEmpty(value, label) {
  if (typeof value !== 'string' || !value.trim()) throw new Error(label + ' must be a non-empty string');
}
function sortedUnique(values, label) {
  if (!Array.isArray(values) || values.some((v) => typeof v !== 'string' || !v.trim())) throw new Error(label + ' must be an array of non-empty strings');
  if (new Set(values).size !== values.length) throw new Error(label + ' contains duplicates');
}
function validatePolicy(policy) {
  exactKeys(policy, ['format', 'requireIntegrity', 'requireHttps', 'allowedRegistryHosts', 'allowedLicenses', 'deniedLicenses', 'unknownLicense'], 'security policy');
  if (policy.format !== POLICY_FORMAT) throw new Error('Unsupported security policy format');
  for (const key of ['requireIntegrity', 'requireHttps']) if (typeof policy[key] !== 'boolean') throw new Error(key + ' must be boolean');
  for (const key of ['allowedRegistryHosts', 'allowedLicenses', 'deniedLicenses']) sortedUnique(policy[key], key);
  if (!['warn', 'fail'].includes(policy.unknownLicense)) throw new Error('unknownLicense must be warn or fail');
  for (const host of policy.allowedRegistryHosts) {
    if (host !== host.toLowerCase() || host.includes('/') || host.includes(':') || host.includes('@')) throw new Error('Registry host must be a lowercase hostname: ' + host);
  }
  return policy;
}
function validateAdvisories(feed) {
  exactKeys(feed, ['format', 'advisories'], 'advisory feed');
  if (feed.format !== ADVISORY_FORMAT || !Array.isArray(feed.advisories)) throw new Error('Unsupported advisory feed format');
  const ids = new Set();
  for (let i = 0; i < feed.advisories.length; i += 1) {
    const a = feed.advisories[i];
    exactKeys(a, ['id', 'package', 'ecosystem', 'affectedVersions', 'severity', 'summary'], 'advisories[' + i + ']');
    for (const key of ['id', 'package', 'ecosystem', 'severity', 'summary']) nonEmpty(a[key], 'advisories[' + i + '].' + key);
    if (a.ecosystem !== 'npm') throw new Error('Only npm advisories are supported');
    if (!SEVERITIES.has(a.severity)) throw new Error('Invalid advisory severity: ' + a.severity);
    sortedUnique(a.affectedVersions, 'advisories[' + i + '].affectedVersions');
    if (!a.affectedVersions.length) throw new Error('Advisory must include at least one exact affected version');
    if (ids.has(a.id)) throw new Error('Duplicate advisory ID: ' + a.id);
    ids.add(a.id);
  }
  return feed;
}
function validIntegrity(value) {
  if (typeof value !== 'string' || !value.trim()) return false;
  const tokens = value.trim().split(/\s+/);
  return tokens.some((token) => {
    const match = /^(sha256|sha384|sha512)-([A-Za-z0-9+/]+={0,2})(?:\?.*)?$/.exec(token);
    if (!match) return false;
    const bytes = Buffer.from(match[2], 'base64');
    const expected = match[1] === 'sha256' ? 32 : match[1] === 'sha384' ? 48 : 64;
    return bytes.length === expected && bytes.toString('base64') === match[2];
  });
}
function packageName(lockPath, item) {
  if (typeof item.name === 'string' && item.name) return item.name;
  const marker = 'node_modules/';
  const index = lockPath.lastIndexOf(marker);
  return index < 0 ? null : lockPath.slice(index + marker.length);
}
function compareDependencyGroups(manifest, rootLock) {
  const mismatches = [];
  for (const group of GROUPS) {
    const declared = manifest[group] ?? {};
    const locked = rootLock[group] ?? {};
    const a = JSON.stringify(Object.fromEntries(Object.entries(declared).sort(([x], [y]) => compareUtf8(x, y))));
    const b = JSON.stringify(Object.fromEntries(Object.entries(locked).sort(([x], [y]) => compareUtf8(x, y))));
    if (a !== b) mismatches.push(group);
  }
  return mismatches;
}
async function readJson(file) {
  const info = await lstat(file);
  if (info.isSymbolicLink() || !info.isFile()) throw new Error('Expected a regular non-symlink JSON file: ' + file);
  const bytes = await readFile(file);
  let value;
  try { value = JSON.parse(bytes.toString('utf8')); }
  catch (error) { throw new Error('Invalid JSON in ' + file + ': ' + error.message); }
  return { value, bytes };
}

export async function auditSupplyChain(directory, options = {}) {
  const root = path.resolve(directory);
  const policyPath = path.resolve(root, options.policy ?? 'vsa.security.json');
  const lockPath = path.join(root, 'package-lock.json');
  const manifestPath = path.join(root, 'package.json');
  const policyRead = await readJson(policyPath);
  const policy = validatePolicy(policyRead.value);
  const lockRead = await readJson(lockPath);
  const manifestRead = await readJson(manifestPath);
  const lock = lockRead.value, manifest = manifestRead.value;
  if (!lock || typeof lock !== 'object' || ![2, 3].includes(lock.lockfileVersion) || !lock.packages || typeof lock.packages !== 'object' || Array.isArray(lock.packages)) {
    throw new Error('package-lock.json must be a valid npm lockfile v2 or v3 with a packages object');
  }
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) throw new Error('package.json must be a JSON object');
  if (typeof manifest.name !== 'string' || !manifest.name.trim() || typeof manifest.version !== 'string' || !manifest.version.trim()) throw new Error('package.json must declare non-empty name and version');
  const findings = [];
  const add = (ruleId, severity, kind, details) => findings.push({ ruleId, severity, kind, ...details });
  const rootPackage = lock.packages[''];
  if (!rootPackage || rootPackage.name !== manifest.name || rootPackage.version !== manifest.version) {
    add('VSA-SC-LOCK-ROOT', 'high', 'manifest-lock-root-mismatch', { message: 'package-lock root package name/version does not match package.json' });
  }
  if (rootPackage) for (const group of compareDependencyGroups(manifest, rootPackage)) {
    add('VSA-SC-LOCK-DECLARATIONS', 'high', 'manifest-lock-dependency-mismatch', { group, message: 'package.json and package-lock root declarations differ' });
  }

  const packages = [];
  for (const lockEntryPath of Object.keys(lock.packages).sort()) {
    if (!lockEntryPath || !lockEntryPath.includes('node_modules/')) continue;
    const item = lock.packages[lockEntryPath];
    if (!item || typeof item !== 'object' || item.link === true || typeof item.version !== 'string') continue;
    const name = packageName(lockEntryPath, item);
    if (!name) {
      add('VSA-SC-PACKAGE-NAME', 'high', 'invalid-package-record', { lockPath: lockEntryPath });
      continue;
    }
    const resolved = typeof item.resolved === 'string' ? item.resolved : null;
    const integrity = typeof item.integrity === 'string' ? item.integrity : null;
    const license = typeof item.license === 'string' && item.license.trim() ? item.license.trim() : null;
    packages.push({ name, version: item.version, lockPath: lockEntryPath, resolved, integrity, license });

    if (policy.requireIntegrity && !integrity) {
      add('VSA-SC-INTEGRITY-MISSING', 'high', 'missing-integrity', { package: name, version: item.version });
    } else if (integrity && !validIntegrity(integrity)) {
      add('VSA-SC-INTEGRITY-MALFORMED', 'high', 'malformed-integrity', { package: name, version: item.version });
    }
    if (policy.requireHttps) {
      if (!resolved) add('VSA-SC-RESOLVED-MISSING', 'high', 'missing-resolved-url', { package: name, version: item.version });
      else {
        let url;
        try { url = new URL(resolved); } catch { url = null; }
        if (!url || url.protocol !== 'https:') add('VSA-SC-HTTPS', 'high', 'non-https-package-source', { package: name, version: item.version, protocol: url?.protocol ?? 'invalid' });
        else if (policy.allowedRegistryHosts.length && !policy.allowedRegistryHosts.includes(url.hostname.toLowerCase())) {
          add('VSA-SC-REGISTRY', 'high', 'unapproved-registry-host', { package: name, version: item.version, host: url.hostname.toLowerCase() });
        }
      }
    }
    if (!license) {
      add('VSA-SC-LICENSE-UNKNOWN', policy.unknownLicense === 'fail' ? 'high' : 'warning', 'unknown-license', { package: name, version: item.version });
    } else if (policy.deniedLicenses.includes(license)) {
      add('VSA-SC-LICENSE-DENIED', 'high', 'denied-license', { package: name, version: item.version, license });
    } else if (policy.allowedLicenses.length && !policy.allowedLicenses.includes(license)) {
      add('VSA-SC-LICENSE-NOT-ALLOWED', 'high', 'license-not-allowed', { package: name, version: item.version, license });
    }
  }
  packages.sort((a, b) => compareUtf8(a.name, b.name) || compareUtf8(a.version, b.version) || compareUtf8(a.lockPath, b.lockPath));

  let advisoryEvidence = { status: 'not-evaluated', sha256: null, advisoryCount: 0, matchedFindings: 0 };
  if (options.advisories) {
    const advisoryPath = path.resolve(root, options.advisories);
    const advisoryRead = await readJson(advisoryPath);
    const feed = validateAdvisories(advisoryRead.value);
    advisoryEvidence = { status: 'evaluated', sha256: sha256(advisoryRead.bytes), advisoryCount: feed.advisories.length, matchedFindings: 0 };
    for (const advisory of feed.advisories) {
      for (const dependency of packages) {
        if (dependency.name === advisory.package && advisory.affectedVersions.includes(dependency.version)) {
          add('VSA-SC-ADVISORY', advisory.severity, 'known-vulnerability', {
            advisoryId: advisory.id, package: dependency.name, version: dependency.version, summary: advisory.summary,
          });
          advisoryEvidence.matchedFindings += 1;
        }
      }
    }
  }
  findings.sort((a, b) => compareUtf8(a.ruleId, b.ruleId) || compareUtf8(a.package ?? '', b.package ?? '') || compareUtf8(a.advisoryId ?? '', b.advisoryId ?? ''));
  const blocking = findings.filter((item) => item.severity !== 'warning');
  const report = {
    format: REPORT_FORMAT,
    policy: { format: POLICY_FORMAT, sha256: sha256(policyRead.bytes) },
    inputs: {
      manifest: { path: 'package.json', sha256: sha256(manifestRead.bytes) },
      lockfile: { path: 'package-lock.json', sha256: sha256(lockRead.bytes), lockfileVersion: lock.lockfileVersion },
    },
    advisoryEvidence,
    summary: {
      packagesScanned: packages.length,
      findings: findings.length,
      blockingFindings: blocking.length,
      warningFindings: findings.length - blocking.length,
      vulnerabilityEvaluation: advisoryEvidence.status,
    },
    passed: blocking.length === 0,
    packages,
    findings,
  };
  const output = path.resolve(root, options.out ?? '.vsa/security-report.json');
  const relative = path.relative(root, output);
  if (!relative || relative.startsWith('..' + path.sep) || path.isAbsolute(relative)) throw new Error('Security report output must remain inside the project');
  await mkdir(path.dirname(output), { recursive: true });
  await writeFile(output, JSON.stringify(report, null, 2) + '\n', { mode: 0o600 });
  return { report, destination: output };
}
