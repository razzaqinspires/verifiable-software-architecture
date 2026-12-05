import { spawn } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { access, lstat, mkdir, open, readFile, readdir, rename, writeFile } from 'node:fs/promises';
import { constants } from 'node:fs';
import path from 'node:path';
import { canonicalJson, sha256, snapshotDirectory } from './core.js';

export const PROVENANCE_FORMAT = 'vsa-build-provenance/v1';
export const MATERIALS_HASH_SPEC = 'vsa-materials-sha256/v1';
const HEX_256 = /^[a-f0-9]{64}$/;
const DEPENDENCY_GROUPS = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'];
const RESERVED_ARTIFACT_ROOTS = new Set(['.git', '.vsa', 'node_modules']);
const compareUtf8 = (a, b) => Buffer.compare(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));

function exactKeys(value, expected, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error(label + ' must be an object');
  const actual = Object.keys(value).sort();
  const wanted = expected.slice().sort();
  if (actual.length !== wanted.length || actual.some((key, index) => key !== wanted[index])) {
    throw new Error(label + ' has missing or unsupported fields');
  }
}

function safeRelative(value, label) {
  if (typeof value !== 'string' || value.length === 0 || value.includes('\\') || value.startsWith('/')) {
    throw new Error(label + ' must be a normalized relative POSIX path');
  }
  const parts = value.split('/');
  if (parts.some((part) => !part || part === '.' || part === '..')) throw new Error(label + ' contains an invalid path segment');
  return value;
}

function resolveInside(root, relative, label) {
  const normalized = safeRelative(relative, label);
  const absolute = path.resolve(root, ...normalized.split('/'));
  const back = path.relative(root, absolute);
  if (!back || back === '.' || back.startsWith('..' + path.sep) || path.isAbsolute(back)) {
    throw new Error(label + ' must resolve to a child path inside the project');
  }
  return absolute;
}

function relativeOption(root, value, defaultValue, label) {
  const resolved = path.resolve(root, value ?? defaultValue);
  const relative = path.relative(root, resolved).split(path.sep).join('/');
  if (!relative || relative === '.' || relative.startsWith('../') || path.isAbsolute(relative)) {
    throw new Error(label + ' must be inside the project directory');
  }
  return safeRelative(relative, label);
}

function isWithinAny(filePath, roots) {
  return roots.some((root) => filePath === root || filePath.startsWith(root + '/'));
}

function safeResolvedOrigin(value) {
  try {
    const parsed = new URL(value);
    if (parsed.protocol === 'file:') return 'file:';
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') return parsed.protocol + '//' + parsed.host;
    return parsed.protocol;
  } catch {
    return null;
  }
}

function materialsDigest(entries) {
  const body = Buffer.from(canonicalJson(entries), 'utf8');
  return sha256(Buffer.concat([Buffer.from('VSA-MATERIALS-SHA256-V1\0', 'utf8'), body]));
}

function validateFileEntries(entries, label) {
  if (!Array.isArray(entries)) throw new Error(label + ' must be an array');
  let previous = '';
  for (let index = 0; index < entries.length; index += 1) {
    const entry = entries[index];
    exactKeys(entry, ['path', 'sha256', 'size'], label + '[' + index + ']');
    safeRelative(entry.path, label + '[' + index + '].path');
    if (!HEX_256.test(entry.sha256)) throw new Error(label + '[' + index + '].sha256 is invalid');
    if (!Number.isSafeInteger(entry.size) || entry.size < 0) throw new Error(label + '[' + index + '].size is invalid');
    if (index > 0 && compareUtf8(previous, entry.path) >= 0) throw new Error(label + ' must be strictly sorted by UTF-8 path bytes');
    previous = entry.path;
  }
}

async function readOptionalJson(filePath) {
  try {
    const bytes = await readFile(filePath);
    let value;
    try { value = JSON.parse(bytes.toString('utf8')); }
    catch (error) { if (error instanceof SyntaxError) throw new Error('Invalid JSON in ' + filePath + ': ' + error.message); throw error; }
    return { exists: true, value, bytes };
  } catch (error) {
    if (error.code === 'ENOENT') return { exists: false, value: null, bytes: null };
    throw error;
  }
}

export async function scanNpmDependencies(directory) {
  const root = path.resolve(directory);
  const manifestRead = await readOptionalJson(path.join(root, 'package.json'));
  const lockRead = await readOptionalJson(path.join(root, 'package-lock.json'));
  const manifest = manifestRead.value;
  const lock = lockRead.value;
  const declarations = [];
  const warnings = [];

  if (manifestRead.exists) {
    if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) throw new Error('package.json must contain a JSON object');
    for (const group of DEPENDENCY_GROUPS) {
      const values = manifest[group] ?? {};
      if (!values || typeof values !== 'object' || Array.isArray(values)) throw new Error('package.json ' + group + ' must be an object');
      for (const name of Object.keys(values).sort(compareUtf8)) {
        if (typeof values[name] !== 'string' || !values[name]) throw new Error('Invalid dependency range for ' + name);
        declarations.push({ name, range: values[name], kind: group });
      }
    }
  } else warnings.push('package.json was not found; npm declarations were not collected');

  const resolvedByKey = new Map();
  if (lockRead.exists) {
    if (!lock || typeof lock !== 'object' || !Number.isInteger(lock.lockfileVersion) || lock.lockfileVersion < 2 || !lock.packages || typeof lock.packages !== 'object' || Array.isArray(lock.packages)) {
      warnings.push('package-lock.json is not a supported npm lockfile v2/v3; resolved package records were not collected');
    } else {
      for (const lockPathKey of Object.keys(lock.packages).sort(compareUtf8)) {
        if (!lockPathKey || !lockPathKey.includes('node_modules/')) continue;
        const item = lock.packages[lockPathKey];
        if (!item || typeof item !== 'object' || typeof item.version !== 'string') continue;
        const marker = 'node_modules/';
        const name = typeof item.name === 'string' && item.name ? item.name : lockPathKey.slice(lockPathKey.lastIndexOf(marker) + marker.length);
        const entry = {
          name,
          version: item.version,
          resolved: typeof item.resolved === 'string' ? safeResolvedOrigin(item.resolved) : null,
          integrity: typeof item.integrity === 'string' ? item.integrity : null,
          license: typeof item.license === 'string' ? item.license : null,
          dev: item.dev === true,
          optional: item.optional === true,
        };
        const key = name + '\0' + item.version + '\0' + (entry.integrity ?? '') + '\0' + (entry.resolved ?? '');
        resolvedByKey.set(key, entry);
      }
    }
  } else if (manifestRead.exists && declarations.length) {
    warnings.push('package-lock.json was not found; resolved versions and integrity values are not evidenced');
  }

  const unsupported = [];
  for (const name of ['pnpm-lock.yaml', 'yarn.lock']) {
    try { await access(path.join(root, name)); unsupported.push(name); }
    catch (error) { if (error.code !== 'ENOENT') throw error; }
  }
  if (unsupported.length) warnings.push('Unsupported lockfile detected (' + unsupported.join(', ') + '); this v0.4 scanner supports npm package-lock v2/v3 only');

  declarations.sort((a, b) => compareUtf8(a.name, b.name) || compareUtf8(a.kind, b.kind));
  const resolved = [...resolvedByKey.values()].sort((a, b) => compareUtf8(a.name, b.name) || compareUtf8(a.version, b.version));
  return {
    ecosystem: 'npm',
    manifestPath: manifestRead.exists ? 'package.json' : null,
    manifestSha256: manifestRead.exists ? sha256(manifestRead.bytes) : null,
    lockfilePath: lockRead.exists ? 'package-lock.json' : null,
    lockfileSha256: lockRead.exists ? sha256(lockRead.bytes) : null,
    lockfileVersion: lock && Number.isInteger(lock.lockfileVersion) ? lock.lockfileVersion : null,
    declarations,
    resolved,
    warnings,
  };
}

async function collectArtifactFiles(root, requested) {
  const output = [];
  for (const item of requested) {
    const absolute = resolveInside(root, item, 'artifact path');
    const info = await lstat(absolute);
    if (info.isSymbolicLink()) throw new Error('Symbolic-link artifact paths are not supported: ' + item);
    if (info.isFile()) {
      output.push(item);
      continue;
    }
    if (!info.isDirectory()) throw new Error('Artifact path is not a regular file or directory: ' + item);
    async function walk(current, relative) {
      const children = await readdir(current, { withFileTypes: true });
      children.sort((a, b) => compareUtf8(a.name, b.name));
      for (const child of children) {
        const nextRelative = relative + '/' + child.name;
        const nextAbsolute = path.join(current, child.name);
        const childInfo = await lstat(nextAbsolute);
        if (childInfo.isSymbolicLink()) throw new Error('Symbolic links are not supported in artifacts: ' + nextRelative);
        if (childInfo.isDirectory()) await walk(nextAbsolute, nextRelative);
        else if (childInfo.isFile()) output.push(nextRelative);
        else throw new Error('Unsupported artifact filesystem entry: ' + nextRelative);
      }
    }
    await walk(absolute, item);
  }
  return [...new Set(output)].sort(compareUtf8);
}

async function hashFileStreaming(absolute, filePath) {
  const before = await lstat(absolute);
  if (before.isSymbolicLink() || !before.isFile()) throw new Error('Expected a regular non-symlink file: ' + filePath);
  const flags = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0);
  const handle = await open(absolute, flags);
  try {
    const opened = await handle.stat({ bigint: true });
    if (!opened.isFile() || opened.dev !== BigInt(before.dev) || opened.ino !== BigInt(before.ino)) throw new Error('File identity changed while opening artifact: ' + filePath);
    const hash = createHash('sha256');
    let size = 0;
    for await (const chunk of handle.createReadStream({ autoClose: false })) { hash.update(chunk); size += chunk.byteLength; }
    const after = await handle.stat({ bigint: true });
    if (after.size !== opened.size || after.mtimeNs !== opened.mtimeNs || after.ctimeNs !== opened.ctimeNs) throw new Error('Artifact changed while it was being hashed: ' + filePath);
    return { path: filePath, sha256: hash.digest('hex'), size };
  } finally { await handle.close(); }
}

async function digestFiles(root, paths) {
  const entries = [];
  for (const filePath of paths) entries.push(await hashFileStreaming(resolveInside(root, filePath, 'file path'), filePath));
  return entries.sort((a, b) => compareUtf8(a.path, b.path));
}

function validateDependencies(value) {
  exactKeys(value, ['ecosystem', 'manifestPath', 'manifestSha256', 'lockfilePath', 'lockfileSha256', 'lockfileVersion', 'declarations', 'resolved', 'warnings'], 'dependencyEvidence');
  if (value.ecosystem !== 'npm') throw new Error('Unsupported dependency ecosystem');
  for (const pair of [['manifestPath', 'manifestSha256'], ['lockfilePath', 'lockfileSha256']]) {
    const filePath = value[pair[0]], digest = value[pair[1]];
    if ((filePath === null) !== (digest === null)) throw new Error('Dependency evidence path and digest must both be null or present');
    if (filePath !== null) {
      safeRelative(filePath, pair[0]);
      if (!HEX_256.test(digest)) throw new Error('Invalid ' + pair[1]);
    }
  }
  if (value.manifestPath !== null && value.manifestPath !== 'package.json') throw new Error('Unsupported manifest path');
  if (value.lockfilePath !== null && value.lockfilePath !== 'package-lock.json') throw new Error('Unsupported lockfile path');
  if (value.lockfileVersion !== null && !Number.isInteger(value.lockfileVersion)) throw new Error('Invalid lockfileVersion');
  if (!Array.isArray(value.declarations) || !Array.isArray(value.resolved) || !Array.isArray(value.warnings)) throw new Error('Dependency evidence arrays are invalid');
  for (const item of value.declarations) {
    exactKeys(item, ['name', 'range', 'kind'], 'dependency declaration');
    if (typeof item.name !== 'string' || !item.name || typeof item.range !== 'string' || !item.range || !DEPENDENCY_GROUPS.includes(item.kind)) throw new Error('Invalid dependency declaration');
  }
  for (const item of value.resolved) {
    exactKeys(item, ['name', 'version', 'resolved', 'integrity', 'license', 'dev', 'optional'], 'resolved dependency');
    if (typeof item.name !== 'string' || !item.name || typeof item.version !== 'string' || !item.version) throw new Error('Invalid resolved dependency');
    for (const key of ['resolved', 'integrity', 'license']) if (item[key] !== null && typeof item[key] !== 'string') throw new Error('Invalid resolved dependency ' + key);
    if (typeof item.dev !== 'boolean' || typeof item.optional !== 'boolean') throw new Error('Invalid dependency flags');
  }
  if (value.warnings.some((item) => typeof item !== 'string')) throw new Error('Dependency warnings must be strings');
}

export function validateProvenance(record) {
  exactKeys(record, ['format', 'createdAt', 'builder', 'invocation', 'environment', 'materials', 'dependencyEvidence', 'requestedArtifacts', 'artifacts', 'artifactErrors', 'buildSucceeded'], 'provenance');
  if (record.format !== PROVENANCE_FORMAT) throw new Error('Unsupported provenance format');
  if (typeof record.createdAt !== 'string' || !Number.isFinite(Date.parse(record.createdAt))) throw new Error('Invalid provenance createdAt');
  exactKeys(record.builder, ['name', 'version'], 'builder');
  if (record.builder.name !== 'VSA Engine' || typeof record.builder.version !== 'string') throw new Error('Invalid builder identity');
  exactKeys(record.invocation, ['command', 'workingDirectory', 'startedAt', 'finishedAt', 'exitCode', 'signal'], 'invocation');
  if (typeof record.invocation.command !== 'string' || !record.invocation.command.trim() || record.invocation.command.length > 4096) throw new Error('Invalid recorded build command');
  if (record.invocation.workingDirectory !== '.') throw new Error('Unsupported working directory');
  for (const key of ['startedAt', 'finishedAt']) if (typeof record.invocation[key] !== 'string' || !Number.isFinite(Date.parse(record.invocation[key]))) throw new Error('Invalid invocation timestamp');
  if (record.invocation.exitCode !== null && (!Number.isSafeInteger(record.invocation.exitCode) || record.invocation.exitCode < 0)) throw new Error('Invalid build exit code');
  if (record.invocation.signal !== null && typeof record.invocation.signal !== 'string') throw new Error('Invalid process signal');
  exactKeys(record.environment, ['node', 'platform', 'arch'], 'environment');
  for (const key of ['node', 'platform', 'arch']) if (typeof record.environment[key] !== 'string' || !record.environment[key]) throw new Error('Invalid environment field ' + key);
  exactKeys(record.materials, ['hashSpec', 'digest', 'entries'], 'materials');
  if (record.materials.hashSpec !== MATERIALS_HASH_SPEC || !HEX_256.test(record.materials.digest)) throw new Error('Invalid materials hash specification or digest');
  validateFileEntries(record.materials.entries, 'materials.entries');
  if (materialsDigest(record.materials.entries) !== record.materials.digest) throw new Error('Materials digest does not match entries');
  validateDependencies(record.dependencyEvidence);
  if (!Array.isArray(record.requestedArtifacts) || !record.requestedArtifacts.length) throw new Error('At least one requested artifact path is required');
  const requested = record.requestedArtifacts.map((item) => safeRelative(item, 'requested artifact path'));
  if (new Set(requested).size !== requested.length) throw new Error('Duplicate requested artifact path');
  for (const item of requested) if (RESERVED_ARTIFACT_ROOTS.has(item.split('/')[0])) throw new Error('Reserved path cannot be an artifact: ' + item);
  if (!Array.isArray(record.artifacts)) throw new Error('artifacts must be an array');
  validateFileEntries(record.artifacts, 'artifacts');
  for (const item of record.artifacts) if (!isWithinAny(item.path, requested)) throw new Error('Artifact is outside requested artifact paths: ' + item.path);
  if (!Array.isArray(record.artifactErrors) || record.artifactErrors.some((item) => typeof item !== 'string')) throw new Error('artifactErrors must be strings');
  if (typeof record.buildSucceeded !== 'boolean') throw new Error('buildSucceeded must be boolean');
  const expectedSuccess = record.invocation.exitCode === 0 && record.invocation.signal === null && record.artifactErrors.length === 0;
  if (record.buildSucceeded !== expectedSuccess) throw new Error('buildSucceeded is inconsistent with execution and artifact status');
  const excluded = requested;
  for (const entry of record.materials.entries) if (isWithinAny(entry.path, excluded)) throw new Error('Requested artifact path is included in materials: ' + entry.path);
  const materialMap = new Map(record.materials.entries.map((item) => [item.path, item.sha256]));
  for (const pair of [['manifestPath', 'manifestSha256'], ['lockfilePath', 'lockfileSha256']]) {
    const filePath = record.dependencyEvidence[pair[0]];
    if (filePath !== null && materialMap.get(filePath) !== record.dependencyEvidence[pair[1]]) throw new Error('Dependency evidence is not bound to the material inventory: ' + filePath);
  }
  return record;
}

async function writeJsonAtomic(filePath, value) {
  await mkdir(path.dirname(filePath), { recursive: true });
  const temporary = filePath + '.' + randomUUID() + '.tmp';
  await writeFile(temporary, JSON.stringify(value, null, 2) + '\n', { flag: 'wx', mode: 0o600 });
  try { await rename(temporary, filePath); }
  catch (error) {
    const { unlink } = await import('node:fs/promises');
    await unlink(temporary).catch(() => {});
    throw error;
  }
}

export async function recordBuild(directory, options = {}) {
  const root = path.resolve(directory);
  const command = options.command;
  const requestedArtifacts = options.artifacts ?? [];
  if (typeof command !== 'string' || !command.trim()) throw new Error('recordBuild requires a non-empty command');
  if (!Array.isArray(requestedArtifacts) || !requestedArtifacts.length) throw new Error('At least one artifact path must be specified');
  const artifactPaths = requestedArtifacts.map((item) => safeRelative(item, 'artifact path'));
  if (new Set(artifactPaths).size !== artifactPaths.length) throw new Error('Duplicate artifact path');
  for (const item of artifactPaths) {
    if (RESERVED_ARTIFACT_ROOTS.has(item.split('/')[0])) throw new Error('Reserved path cannot be an artifact: ' + item);
    if (item === 'package.json' || item === 'package-lock.json') throw new Error('Dependency manifests cannot be selected as build artifacts: ' + item);
  }
  const outputRelative = relativeOption(root, options.outputPath, '.vsa/provenance.json', 'provenance output path');
  if (!outputRelative.startsWith('.vsa/')) throw new Error('Provenance output must be stored under the root .vsa/ directory');
  if (isWithinAny(outputRelative, artifactPaths) || artifactPaths.some((item) => isWithinAny(item, [outputRelative]))) {
    throw new Error('Provenance output and requested artifact paths must not overlap');
  }
  const before = await snapshotDirectory(root);
  const excludedFromMaterials = (filePath) => isWithinAny(filePath, artifactPaths) || filePath === outputRelative;
  const materialEntries = before.entries.filter((item) => !excludedFromMaterials(item.path));
  const dependencies = await scanNpmDependencies(root);
  const startedAt = new Date().toISOString();
  const outcome = await new Promise((resolve, reject) => {
    const child = spawn(command, { cwd: root, shell: true, stdio: 'inherit', env: process.env });
    child.once('error', reject);
    child.once('close', (code, signal) => resolve({ exitCode: code, signal }));
  });
  const finishedAt = new Date().toISOString();
  const artifacts = [];
  const artifactErrors = [];
  try {
    const files = await collectArtifactFiles(root, artifactPaths);
    artifacts.push(...await digestFiles(root, files));
    for (const requested of artifactPaths) {
      if (!files.some((filePath) => filePath === requested || filePath.startsWith(requested + '/'))) {
        artifactErrors.push('No regular artifact files found at ' + requested);
      }
    }
  } catch (error) {
    artifactErrors.push(error.message);
  }
  const record = {
    format: PROVENANCE_FORMAT,
    createdAt: new Date().toISOString(),
    builder: { name: 'VSA Engine', version: '0.5.0' },
    invocation: { command, workingDirectory: '.', startedAt, finishedAt, exitCode: outcome.exitCode, signal: outcome.signal },
    environment: { node: process.version, platform: process.platform, arch: process.arch },
    materials: { hashSpec: MATERIALS_HASH_SPEC, digest: materialsDigest(materialEntries), entries: materialEntries },
    dependencyEvidence: dependencies,
    requestedArtifacts: artifactPaths,
    artifacts,
    artifactErrors,
    buildSucceeded: outcome.exitCode === 0 && outcome.signal === null && artifactErrors.length === 0,
  };
  validateProvenance(record);
  const outputAbsolute = resolveInside(root, outputRelative, 'provenance output path');
  await writeJsonAtomic(outputAbsolute, record);
  return { record, destination: outputAbsolute };
}

function compareInventories(expectedEntries, actualEntries) {
  const expected = new Map(expectedEntries.map((item) => [item.path, item]));
  const actual = new Map(actualEntries.map((item) => [item.path, item]));
  const changed = [];
  const missing = [];
  const added = [];
  for (const [filePath, entry] of expected) {
    const measured = actual.get(filePath);
    if (!measured) missing.push(filePath);
    else if (entry.sha256 !== measured.sha256 || entry.size !== measured.size) changed.push(filePath);
  }
  for (const filePath of actual.keys()) if (!expected.has(filePath)) added.push(filePath);
  return { changed, missing, added };
}

export async function verifyProvenance(directory, provenancePath = '.vsa/provenance.json') {
  const root = path.resolve(directory);
  const recordRelative = relativeOption(root, provenancePath, '.vsa/provenance.json', 'provenance path');
  const record = validateProvenance(JSON.parse(await readFile(resolveInside(root, recordRelative, 'provenance path'), 'utf8')));
  const currentSnapshot = await snapshotDirectory(root);
  const excluded = [...record.requestedArtifacts, recordRelative];
  const currentMaterials = currentSnapshot.entries.filter((item) => !isWithinAny(item.path, excluded));
  const materialDiff = compareInventories(record.materials.entries, currentMaterials);
  let currentArtifactEntries = [];
  const artifactDiscoveryErrors = [];
  try {
    const files = await collectArtifactFiles(root, record.requestedArtifacts);
    currentArtifactEntries = await digestFiles(root, files);
  } catch (error) {
    artifactDiscoveryErrors.push(error.message);
  }
  const artifactDiff = compareInventories(record.artifacts, currentArtifactEntries);
  const valid = record.buildSucceeded
    && !materialDiff.changed.length && !materialDiff.missing.length && !materialDiff.added.length
    && !artifactDiff.changed.length && !artifactDiff.missing.length && !artifactDiff.added.length
    && !artifactDiscoveryErrors.length;
  return {
    valid,
    buildSucceeded: record.buildSucceeded,
    materials: materialDiff,
    artifacts: artifactDiff,
    artifactDiscoveryErrors,
    materialCount: record.materials.entries.length,
    artifactCount: record.artifacts.length,
    materialsDigest: record.materials.digest,
  };
}


function artifactDigest(entries) {
  return sha256(Buffer.concat([Buffer.from('VSA-ARTIFACTS-SHA256-V1\0', 'utf8'), Buffer.from(canonicalJson(entries), 'utf8')]));
}

export async function compareBuilds(directory, options = {}) {
  const root = path.resolve(directory);
  const leftRelative = relativeOption(root, options.left, null, 'left provenance path');
  const rightRelative = relativeOption(root, options.right, null, 'right provenance path');
  const outputRelative = relativeOption(root, options.outputPath, '.vsa/build-comparison.json', 'comparison output path');
  for (const value of [leftRelative, rightRelative, outputRelative]) {
    if (!value.startsWith('.vsa/')) throw new Error('Build comparison evidence paths must be stored under the root .vsa/ directory');
  }
  if (leftRelative === rightRelative) throw new Error('Left and right provenance paths must be different');
  if (outputRelative === leftRelative || outputRelative === rightRelative) throw new Error('Comparison output cannot overwrite an input provenance record');
  const leftBytes = await readFile(resolveInside(root, leftRelative, 'left provenance path'));
  const rightBytes = await readFile(resolveInside(root, rightRelative, 'right provenance path'));
  const left = validateProvenance(JSON.parse(leftBytes.toString('utf8')));
  const right = validateProvenance(JSON.parse(rightBytes.toString('utf8')));
  const artifactDiff = compareInventories(left.artifacts, right.artifacts);
  const checks = {
    bothBuildsSucceeded: left.buildSucceeded && right.buildSucceeded,
    sameCommand: left.invocation.command === right.invocation.command,
    sameMaterials: left.materials.digest === right.materials.digest,
    sameDependencies: canonicalJson(left.dependencyEvidence) === canonicalJson(right.dependencyEvidence),
    sameEnvironment: canonicalJson(left.environment) === canonicalJson(right.environment),
    sameArtifacts: !artifactDiff.changed.length && !artifactDiff.missing.length && !artifactDiff.added.length,
  };
  const comparison = {
    format: 'vsa-build-comparison/v1',
    createdAt: new Date().toISOString(),
    inputs: { left: { path: leftRelative, sha256: sha256(leftBytes) }, right: { path: rightRelative, sha256: sha256(rightBytes) } },
    checks,
    artifactDigests: { left: artifactDigest(left.artifacts), right: artifactDigest(right.artifacts) },
    artifactDiff,
    reproducible: Object.values(checks).every(Boolean),
  };
  await writeJsonAtomic(resolveInside(root, outputRelative, 'comparison output path'), comparison);
  return { comparison, destination: path.resolve(root, outputRelative) };
}

function npmPurl(name, version) {
  return 'pkg:npm/' + name.split('/').map(encodeURIComponent).join('/') + '@' + encodeURIComponent(version);
}

export async function exportCycloneDx(provenancePath, outputPath) {
  const record = validateProvenance(JSON.parse(await readFile(path.resolve(provenancePath), 'utf8')));
  const components = record.dependencyEvidence.resolved.map((item) => ({
    type: 'library', name: item.name, version: item.version, purl: npmPurl(item.name, item.version),
    properties: [
      { name: 'vsa:npm:resolved', value: item.resolved ?? '' },
      { name: 'vsa:npm:integrity', value: item.integrity ?? '' },
      { name: 'vsa:npm:license-observed', value: item.license ?? 'NOASSERTION' },
      { name: 'vsa:npm:dev', value: String(item.dev) },
      { name: 'vsa:npm:optional', value: String(item.optional) },
    ],
  }));
  const bom = {
    bomFormat: 'CycloneDX', specVersion: '1.5', version: 1, serialNumber: 'urn:uuid:' + randomUUID(),
    metadata: {
      timestamp: new Date().toISOString(),
      tools: { components: [{ type: 'application', name: 'VSA Engine', version: '0.5.0' }] },
      properties: [{ name: 'vsa:provenance-format', value: record.format }, { name: 'vsa:materials-digest', value: record.materials.digest }],
    },
    components,
  };
  await writeJsonAtomic(path.resolve(outputPath), bom);
  return { destination: path.resolve(outputPath), componentCount: components.length };
}

export async function exportSpdx(provenancePath, outputPath) {
  const record = validateProvenance(JSON.parse(await readFile(path.resolve(provenancePath), 'utf8')));
  const packages = record.dependencyEvidence.resolved.map((item) => {
    const packageId = 'SPDXRef-' + sha256(item.name + '@' + item.version).slice(0, 16);
    return {
      SPDXID: packageId, name: item.name, versionInfo: item.version, downloadLocation: 'NOASSERTION',
      filesAnalyzed: false, licenseConcluded: 'NOASSERTION', licenseDeclared: 'NOASSERTION',
      copyrightText: 'NOASSERTION',
      comment: 'VSA observed license metadata: ' + (item.license ?? 'NOASSERTION') + '; npm resolved: ' + (item.resolved ?? 'NOASSERTION') + '; integrity: ' + (item.integrity ?? 'NOASSERTION'),
      externalRefs: [{ referenceCategory: 'PACKAGE-MANAGER', referenceType: 'purl', referenceLocator: npmPurl(item.name, item.version) }],
    };
  });
  const document = {
    spdxVersion: 'SPDX-2.3', dataLicense: 'CC0-1.0', SPDXID: 'SPDXRef-DOCUMENT',
    name: 'VSA dependency evidence', documentNamespace: 'https://vsa.invalid/spdx/' + randomUUID(),
    creationInfo: { created: new Date().toISOString(), creators: ['Tool: VSA Engine-0.5.0'] },
    packages,
    relationships: packages.map((item) => ({ spdxElementId: 'SPDXRef-DOCUMENT', relationshipType: 'DESCRIBES', relatedSpdxElement: item.SPDXID })),
    comment: 'Generated from vsa-build-provenance/v1 dependency evidence. License conclusions are intentionally NOASSERTION; observed npm metadata is recorded as a comment.',
  };
  await writeJsonAtomic(path.resolve(outputPath), document);
  return { destination: path.resolve(outputPath), componentCount: packages.length };
}
