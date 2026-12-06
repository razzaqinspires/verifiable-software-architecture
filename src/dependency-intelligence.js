const VERSION = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/;
function parseVersion(input) {
  if (typeof input !== 'string') return null;
  const m = VERSION.exec(input.trim());
  if (!m) return null;
  const identifiers = m[4] ? m[4].split('.') : [];
  if (identifiers.some((x) => /^0\d+$/.test(x))) return null;
  const prerelease = identifiers.map((x) => /^\d+$/.test(x) ? Number(x) : x);
  return { major: Number(m[1]), minor: Number(m[2]), patch: Number(m[3]), prerelease };
}
function compare(a, b) {
  for (const key of ['major', 'minor', 'patch']) if (a[key] !== b[key]) return a[key] < b[key] ? -1 : 1;
  if (!a.prerelease.length || !b.prerelease.length) return a.prerelease.length === b.prerelease.length ? 0 : a.prerelease.length ? -1 : 1;
  for (let i = 0; i < Math.max(a.prerelease.length, b.prerelease.length); i++) {
    const x = a.prerelease[i], y = b.prerelease[i];
    if (x === undefined || y === undefined) return x === y ? 0 : x === undefined ? -1 : 1;
    if (x === y) continue;
    if (typeof x === 'number' && typeof y === 'number') return x < y ? -1 : 1;
    if (typeof x === 'number') return -1;
    if (typeof y === 'number') return 1;
    return x < y ? -1 : 1;
  }
  return 0;
}
function comparator(token) {
  const m = /^(>=|<=|>|<|=|\^|~)?(.+)$/.exec(token);
  if (!m) throw new Error('Invalid semver comparator: ' + token);
  const op = m[1] || '=', version = parseVersion(m[2]);
  if (!version) throw new Error('Invalid semantic version: ' + m[2]);
  if (op === '^') {
    const upper = version.major ? { major: version.major + 1, minor: 0, patch: 0, prerelease: [] }
      : version.minor ? { major: 0, minor: version.minor + 1, patch: 0, prerelease: [] }
      : { major: 0, minor: 0, patch: version.patch + 1, prerelease: [] };
    return (v) => compare(v, version) >= 0 && compare(v, upper) < 0;
  }
  if (op === '~') {
    const upper = { major: version.major, minor: version.minor + 1, patch: 0, prerelease: [] };
    return (v) => compare(v, version) >= 0 && compare(v, upper) < 0;
  }
  return (v) => { const c = compare(v, version); return op === '>=' ? c >= 0 : op === '<=' ? c <= 0 : op === '>' ? c > 0 : op === '<' ? c < 0 : c === 0; };
}
function partialRange(part) {
  const trimmed = part.trim();
  if (!trimmed || trimmed === '*' || /^x$/i.test(trimmed)) return () => true;
  const hyphen = /^(\S+)\s+-\s+(\S+)$/.exec(trimmed);
  if (hyphen) return (v) => comparator('>=' + hyphen[1])(v) && comparator('<=' + hyphen[2])(v);
  const tokens = trimmed.split(/\s+/);
  const tests = tokens.map((token) => {
    const m = /^(>=|<=|>|<|=|\^|~)?(\d+|[xX*])(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?$/.exec(token);
    if (m && (m[2] === '*' || m[2].toLowerCase() === 'x' || m[3] === undefined || m[3] === '*' || /^x$/i.test(m[3]) || m[4] === undefined || m[4] === '*' || /^x$/i.test(m[4]))) {
      const op = m[1] || '';
      const nums = [m[2], m[3], m[4]];
      const count = nums.filter((x) => x !== undefined && !/^[x*]$/i.test(x)).length;
      if (op && !['=', '>=', '<=', '>', '<'].includes(op)) throw new Error('Partial versions do not support ' + op);
      if (!count) return () => true;
      const lower = nums.slice(0, count).map(Number);
      const matches = (v) => lower.every((n, i) => [v.major, v.minor, v.patch][i] === n);
      if (op === '>=') return (v) => compare(v, { major: lower[0] ?? 0, minor: lower[1] ?? 0, patch: lower[2] ?? 0, prerelease: [] }) >= 0;
      if (op === '>') return (v) => compare(v, { major: lower[0] ?? 0, minor: lower[1] ?? 0, patch: lower[2] ?? 0, prerelease: [] }) > 0;
      if (op === '<=') return (v) => matches(v) || compare(v, { major: lower[0] ?? 0, minor: lower[1] ?? 0, patch: lower[2] ?? 0, prerelease: [] }) <= 0;
      if (op === '<') return (v) => compare(v, { major: lower[0] ?? 0, minor: lower[1] ?? 0, patch: lower[2] ?? 0, prerelease: [] }) < 0;
      return matches;
    }
    return comparator(token);
  });
  return (v) => tests.every((fn) => fn(v));
}
export function satisfies(versionText, rangeText) {
  const version = parseVersion(versionText);
  if (!version) throw new Error('Invalid installed semantic version: ' + versionText);
  if (typeof rangeText !== 'string' || !rangeText.trim()) throw new Error('Version range must be a non-empty string');
  return rangeText.split('||').some((part) => {
    const predicate = partialRange(part);
    if (!predicate(version)) return false;
    if (!version.prerelease.length) return true;
    // SemVer excludes prereleases unless this comparator set explicitly mentions
    // a prerelease for the same major.minor.patch tuple.
    const mentionsSameCorePrerelease = part.split(/\s+/).some((token) => {
      const match = /(?:^|[<>=~^])?(\d+)\.(\d+)\.(\d+)-[0-9A-Za-z.-]+/.exec(token);
      return match && Number(match[1]) === version.major &&
        Number(match[2]) === version.minor && Number(match[3]) === version.patch;
    });
    return Boolean(mentionsSameCorePrerelease);
  });
}
function packageName(lockPath, record) {
  if (typeof record.name === 'string' && record.name) return record.name;
  const marker = 'node_modules/';
  const i = lockPath.lastIndexOf(marker);
  return i < 0 ? null : lockPath.slice(i + marker.length);
}
function resolvePackagePath(fromPath, name, packagePaths) {
  let base = fromPath;
  while (true) {
    const candidate = (base ? base + '/' : '') + 'node_modules/' + name;
    if (packagePaths.has(candidate)) return candidate;
    const index = base.lastIndexOf('/node_modules/');
    if (index < 0) {
      const rootCandidate = 'node_modules/' + name;
      return packagePaths.has(rootCandidate) ? rootCandidate : null;
    }
    base = base.slice(0, index);
  }
}
export function analyzeNpmDependencyGraph(lock) {
  if (!lock || !lock.packages || typeof lock.packages !== 'object' || Array.isArray(lock.packages)) throw new Error('A valid npm lockfile packages object is required');
  const records = new Map();
  for (const [lockPath, item] of Object.entries(lock.packages)) {
    if (!lockPath || !lockPath.includes('node_modules/') || !item || item.link === true || typeof item.version !== 'string') continue;
    const name = packageName(lockPath, item);
    if (!name) continue;
    records.set(lockPath, {
      path: lockPath, name, version: item.version,
      dependencies: item.dependencies ?? {},
      optionalDependencies: item.optionalDependencies ?? {},
      peerDependencies: item.peerDependencies ?? {},
      peerDependenciesMeta: item.peerDependenciesMeta ?? {},
    });
  }
  const edges = [];
  const unresolved = [];
  for (const record of records.values()) {
    const declared = { ...record.dependencies, ...record.optionalDependencies };
    for (const [dependency, resolvedRange] of Object.entries(declared)) {
      const targetPath = resolvePackagePath(record.path, dependency, records);
      const isPeer = Object.hasOwn(record.peerDependencies, dependency);
      const optional = Object.hasOwn(record.optionalDependencies, dependency) ||
        record.peerDependenciesMeta?.[dependency]?.optional === true;
      const kind = isPeer ? 'peer' : optional ? 'optional' : 'runtime';
      const range = isPeer ? record.peerDependencies[dependency] : resolvedRange;
      if (targetPath) edges.push({ from: record.path, to: targetPath, dependency, range, kind, ...(isPeer ? { optional } : {}) });
      else unresolved.push({ from: record.path, dependency, range, kind });
    }
    for (const [dependency, range] of Object.entries(record.peerDependencies)) {
      if (Object.hasOwn(declared, dependency)) continue;
      const targetPath = resolvePackagePath(record.path, dependency, records);
      const optional = record.peerDependenciesMeta?.[dependency]?.optional === true;
      if (targetPath) edges.push({ from: record.path, to: targetPath, dependency, range, kind: 'peer', optional });
      else if (!optional) unresolved.push({ from: record.path, dependency, range, kind: 'peer' });
    }
  }
  edges.sort((a, b) => a.from.localeCompare(b.from) || a.dependency.localeCompare(b.dependency) || a.to.localeCompare(b.to));
  unresolved.sort((a, b) => a.from.localeCompare(b.from) || a.dependency.localeCompare(b.dependency));
  const adjacency = new Map([...records.keys()].map((key) => [key, []]));
  for (const edge of edges) adjacency.get(edge.from).push(edge.to);
  let index = 0; const stack = [], onStack = new Set(), indices = new Map(), low = new Map(), cycles = [];
  function visit(node) {
    indices.set(node, index); low.set(node, index++); stack.push(node); onStack.add(node);
    for (const next of adjacency.get(node) ?? []) {
      if (!indices.has(next)) { visit(next); low.set(node, Math.min(low.get(node), low.get(next))); }
      else if (onStack.has(next)) low.set(node, Math.min(low.get(node), indices.get(next)));
    }
    if (low.get(node) === indices.get(node)) {
      const component = []; let current;
      do { current = stack.pop(); onStack.delete(current); component.push(current); } while (current !== node);
      if (component.length > 1 || (adjacency.get(node) ?? []).includes(node)) cycles.push(component.sort());
    }
  }
  for (const node of adjacency.keys()) if (!indices.has(node)) visit(node);
  cycles.sort((a, b) => a[0].localeCompare(b[0]));
  return {
    format: 'vsa-dependency-graph/v1',
    packageManager: 'npm',
    summary: { packages: records.size, edges: edges.length, unresolved: unresolved.length, cycles: cycles.length },
    nodes: [...records.values()].sort((a, b) => a.path.localeCompare(b.path)).map(({ path, name, version }) => ({ path, name, version })),
    edges, unresolved, cycles,
  };
}
export function evaluateAdvisories(graph, feed) {
  if (!feed || feed.format !== 'vsa-advisory-feed/v2' || !Array.isArray(feed.advisories)) throw new Error('Unsupported advisory feed format; expected vsa-advisory-feed/v2');
  const findings = [];
  for (const advisory of feed.advisories) {
    if (!advisory || typeof advisory.id !== 'string' || typeof advisory.package !== 'string' || typeof advisory.affectedRange !== 'string' || typeof advisory.severity !== 'string') throw new Error('Malformed range advisory record');
    for (const node of graph.nodes) if (node.name === advisory.package && satisfies(node.version, advisory.affectedRange)) {
      findings.push({ advisoryId: advisory.id, package: node.name, version: node.version, path: node.path, affectedRange: advisory.affectedRange, severity: advisory.severity, summary: advisory.summary ?? '' });
    }
  }
  findings.sort((a, b) => a.package.localeCompare(b.package) || a.version.localeCompare(b.version) || a.advisoryId.localeCompare(b.advisoryId));
  return { format: 'vsa-dependency-risk-report/v1', summary: { findings: findings.length, affectedPackages: new Set(findings.map((x) => x.path)).size }, findings };
}


// Shared normalized graph output for non-npm lockfiles.
function normalizedGraph(packageManager, nodes, edges, unresolved) {
  edges.sort((a, b) => a.from.localeCompare(b.from) || a.dependency.localeCompare(b.dependency) || a.to.localeCompare(b.to));
  unresolved.sort((a, b) => a.from.localeCompare(b.from) || a.dependency.localeCompare(b.dependency));
  const adjacency = new Map(nodes.map((node) => [node.path, []]));
  for (const edge of edges) if (adjacency.has(edge.from) && adjacency.has(edge.to)) adjacency.get(edge.from).push(edge.to);
  let index = 0;
  const stack = [], onStack = new Set(), indices = new Map(), low = new Map(), cycles = [];
  function visit(node) {
    indices.set(node, index); low.set(node, index++); stack.push(node); onStack.add(node);
    for (const next of adjacency.get(node) ?? []) {
      if (!indices.has(next)) { visit(next); low.set(node, Math.min(low.get(node), low.get(next))); }
      else if (onStack.has(next)) low.set(node, Math.min(low.get(node), indices.get(next)));
    }
    if (low.get(node) === indices.get(node)) {
      const component = []; let current;
      do { current = stack.pop(); onStack.delete(current); component.push(current); } while (current !== node);
      if (component.length > 1 || (adjacency.get(node) ?? []).includes(node)) cycles.push(component.sort());
    }
  }
  for (const node of adjacency.keys()) if (!indices.has(node)) visit(node);
  cycles.sort((a, b) => a[0].localeCompare(b[0]));
  nodes.sort((a, b) => a.path.localeCompare(b.path));
  return {
    format: 'vsa-dependency-graph/v1', packageManager,
    summary: { packages: nodes.length, edges: edges.length, unresolved: unresolved.length, cycles: cycles.length },
    nodes, edges, unresolved, cycles,
  };
}

function yamlColonIndex(line) {
  let quote = null;
  for (let i = 0; i < line.length; i += 1) {
    const char = line[i];
    if (quote === '"') {
      if (char === '\\') { i += 1; continue; }
      if (char === '"') quote = null;
    } else if (quote === "'") {
      if (char === "'" && line[i + 1] === "'") { i += 1; continue; }
      if (char === "'") quote = null;
    } else if (char === '"' || char === "'") quote = char;
    else if (char === ':' && (i + 1 === line.length || /\s/.test(line[i + 1]))) return i;
  }
  return -1;
}
function parseYamlScalar(raw) {
  const value = raw.trim();
  if (value === '{}') return {};
  if (value === '[]') return [];
  if (value === 'null' || value === '~') return null;
  if (value === 'true') return true;
  if (value === 'false') return false;
  if (value.startsWith("'") && value.endsWith("'")) return value.slice(1, -1).replace(/''/g, "'");
  if (value.startsWith('"') && value.endsWith('"')) {
    try { return JSON.parse(value); } catch { throw new Error('Unsupported quoted YAML scalar: ' + value); }
  }
  if (/^-?\d+$/.test(value)) return Number(value);
  return value;
}

// Deliberately strict map-only YAML reader for pnpm lockfile structures.
// It rejects unsupported syntax rather than silently manufacturing dependency edges.
function parsePnpmYamlDocument(text) {
  if (typeof text !== 'string' || !text.trim()) throw new Error('pnpm lockfile must be non-empty text');
  const documents = text.split(/^---\s*$/m).map((part) => part.trim()).filter(Boolean);
  const source = documents.at(-1) ?? '';
  const root = {};
  const stack = [{ indent: -1, value: root }];
  for (const [lineIndex, line] of source.split(/\r?\n/).entries()) {
    if (!line.trim() || /^\s*#/.test(line) || /^\s*\.\.\.$/.test(line)) continue;
    if (/\t/.test(line.match(/^\s*/)?.[0] ?? '')) throw new Error('Tabs are not supported in pnpm YAML indentation at line ' + (lineIndex + 1));
    const indent = line.length - line.trimStart().length;
    const trimmed = line.trim();
    if (trimmed.startsWith('- ')) continue;
    const colon = yamlColonIndex(trimmed);
    if (colon < 0) throw new Error('Unsupported pnpm YAML syntax at line ' + (lineIndex + 1));
    const key = String(parseYamlScalar(trimmed.slice(0, colon)));
    if (!key || key === 'null') throw new Error('Invalid pnpm YAML key at line ' + (lineIndex + 1));
    while (stack.length > 1 && stack.at(-1).indent >= indent) stack.pop();
    const parent = stack.at(-1).value;
    if (!parent || typeof parent !== 'object' || Array.isArray(parent)) throw new Error('Unsupported pnpm YAML nesting at line ' + (lineIndex + 1));
    if (Object.hasOwn(parent, key)) throw new Error('Duplicate pnpm YAML key: ' + key);
    const rawValue = trimmed.slice(colon + 1).trim();
    if (!rawValue) {
      const child = {};
      parent[key] = child;
      stack.push({ indent, value: child });
    } else {
      parent[key] = parseYamlScalar(rawValue);
    }
  }
  return root;
}

function pnpmPackageKey(input) {
  if (typeof input !== 'string') return null;
  const key = input.replace(/^\/+/, '');
  const separator = key.startsWith('@') ? key.indexOf('@', key.indexOf('/') + 1) : key.indexOf('@');
  if (separator <= 0) return null;
  const name = key.slice(0, separator);
  let version = key.slice(separator + 1);
  const suffixes = [version.indexOf('('), version.indexOf('_')].filter((value) => value >= 0);
  if (suffixes.length) version = version.slice(0, Math.min(...suffixes));
  if (!name || !version) return null;
  return { name, version, baseKey: name + '@' + version };
}
function pnpmTarget(name, reference, recordsByKey, records) {
  if (typeof reference !== 'string' || reference.startsWith('link:')) return null;
  const exact = [reference, name + '@' + reference];
  for (const candidate of exact) if (recordsByKey.has(candidate)) return recordsByKey.get(candidate);
  const parsed = pnpmPackageKey(reference);
  if (parsed) {
    const candidates = records.filter((record) => record.baseKey === parsed.baseKey);
    if (candidates.length === 1) return candidates[0];
    if (candidates.length > 1) return null;
  }
  const matches = records.filter((record) => record.name === name && record.version === reference);
  return matches.length === 1 ? matches[0] : null;
}

export function analyzePnpmLockfile(text) {
  const lock = parsePnpmYamlDocument(text);
  const lockVersion = String(lock.lockfileVersion ?? '');
  const major = Number(lockVersion.split('.')[0]);
  if (![6, 9].includes(major)) throw new Error('Unsupported pnpm lockfileVersion: ' + (lockVersion || 'missing') + '; supported formats are v6 and v9');
  if (!lock.packages || typeof lock.packages !== 'object' || Array.isArray(lock.packages)) throw new Error('pnpm lockfile packages map is required');
  const metadata = lock.packages;
  const snapshots = major === 9 ? lock.snapshots : lock.packages;
  if (!snapshots || typeof snapshots !== 'object' || Array.isArray(snapshots)) throw new Error('pnpm snapshots map is required for lockfile v9');

  const records = [];
  const recordsByKey = new Map();
  for (const [key, snapshot] of Object.entries(snapshots)) {
    if (!snapshot || typeof snapshot !== 'object' || Array.isArray(snapshot)) throw new Error('Malformed pnpm snapshot: ' + key);
    const parsed = pnpmPackageKey(key);
    if (!parsed) throw new Error('Unsupported pnpm package key: ' + key);
    const packageInfo = metadata[parsed.baseKey] ?? metadata['/' + parsed.baseKey] ?? (major === 6 ? snapshot : null);
    const name = packageInfo?.name ?? parsed.name;
    const version = packageInfo?.version ?? parsed.version;
    if (typeof name !== 'string' || typeof version !== 'string') throw new Error('Missing pnpm package identity for ' + key);
    const record = {
      key, baseKey: parsed.baseKey, name, version, path: 'pnpm:' + key,
      snapshot, packageInfo: packageInfo ?? {},
    };
    records.push(record);
    recordsByKey.set(key, record);
  }

  const edges = [], unresolved = [];
  for (const record of records) {
    const peerDependencies = record.packageInfo.peerDependencies ?? {};
    const peerMeta = record.packageInfo.peerDependenciesMeta ?? {};
    const groups = [
      ['dependencies', 'runtime'],
      ['optionalDependencies', 'optional'],
    ];
    for (const [group, defaultKind] of groups) {
      const dependencies = record.snapshot[group] ?? {};
      if (!dependencies || typeof dependencies !== 'object' || Array.isArray(dependencies)) throw new Error('Malformed pnpm ' + group + ' for ' + record.key);
      for (const [dependency, reference] of Object.entries(dependencies)) {
        const target = pnpmTarget(dependency, reference, recordsByKey, records);
        const isPeer = Object.hasOwn(peerDependencies, dependency);
        const kind = isPeer ? 'peer' : defaultKind;
        const optional = isPeer && peerMeta[dependency]?.optional === true;
        if (target) edges.push({ from: record.path, to: target.path, dependency, range: isPeer ? peerDependencies[dependency] : reference, kind, ...(isPeer ? { optional } : {}) });
        else if (typeof reference === 'string' && !reference.startsWith('link:')) unresolved.push({ from: record.path, dependency, range: reference, kind });
      }
    }
  }
  return normalizedGraph('pnpm', records.map(({ path, name, version }) => ({ path, name, version })), edges, unresolved);
}

function yarnScalar(raw) {
  const value = raw.trim();
  if (value.startsWith('"') && value.endsWith('"')) {
    try { return JSON.parse(value); } catch { throw new Error('Invalid quoted Yarn lockfile value'); }
  }
  if (value.startsWith("'") && value.endsWith("'")) return value.slice(1, -1).replace(/''/g, "'");
  return value;
}
function splitYarnHeader(header) {
  const whole = header.trim();
  if ((whole.startsWith('"') && whole.endsWith('"')) || (whole.startsWith("'") && whole.endsWith("'"))) {
    const quote = whole[0];
    let closing = -1;
    for (let i = 1; i < whole.length; i += 1) {
      if (quote === '"' && whole[i] === '\\') { i += 1; continue; }
      if (whole[i] === quote) { closing = i; break; }
    }
    // Yarn may quote the complete comma-separated selector key, or quote each selector.
    if (closing === whole.length - 1) header = whole.slice(1, -1);
  }
  const parts = [];
  let start = 0, quote = null;
  for (let i = 0; i < header.length; i += 1) {
    const char = header[i];
    if (quote === '"') {
      if (char === '\\') { i += 1; continue; }
      if (char === '"') quote = null;
    } else if (quote === "'") {
      if (char === "'" && header[i + 1] === "'") { i += 1; continue; }
      if (char === "'") quote = null;
    } else if (char === '"' || char === "'") quote = char;
    else if (char === ',') { parts.push(header.slice(start, i).trim()); start = i + 1; }
  }
  parts.push(header.slice(start).trim());
  return parts.filter(Boolean).map(yarnScalar);
}
function yarnDescriptor(descriptor) {
  const separator = descriptor.startsWith('@') ? descriptor.indexOf('@', descriptor.indexOf('/') + 1) : descriptor.indexOf('@');
  if (separator <= 0 || separator === descriptor.length - 1) return null;
  return { name: descriptor.slice(0, separator), range: descriptor.slice(separator + 1) };
}
function yarnPair(line) {
  const colon = yamlColonIndex(line);
  if (colon >= 0) return [String(yarnScalar(line.slice(0, colon))), String(yarnScalar(line.slice(colon + 1)))];
  let quote = null, split = -1;
  for (let i = 0; i < line.length; i += 1) {
    const char = line[i];
    if (quote === '"') {
      if (char === '\\') { i += 1; continue; }
      if (char === '"') quote = null;
    } else if (quote === "'") {
      if (char === "'") quote = null;
    } else if (char === '"' || char === "'") quote = char;
    else if (/\s/.test(char)) { split = i; break; }
  }
  if (split < 0) throw new Error('Malformed Yarn dependency mapping: ' + line);
  return [String(yarnScalar(line.slice(0, split))), String(yarnScalar(line.slice(split + 1)))];
}
function parseYarnLockfile(text) {
  if (typeof text !== 'string' || !text.trim()) throw new Error('Yarn lockfile must be non-empty text');
  const entries = [];
  let current = null, section = null, hasBerryMetadata = false, hasClassicHeader = false;
  for (const [lineIndex, line] of text.split(/\r?\n/).entries()) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) {
      if (/^#\s*yarn lockfile v1\s*$/.test(trimmed)) hasClassicHeader = true;
      continue;
    }
    const indent = line.length - line.trimStart().length;
    if (indent === 0 && trimmed.endsWith(':')) {
      const header = trimmed.slice(0, -1);
      if (header === '__metadata') { hasBerryMetadata = true; current = null; section = null; continue; }
      const selectors = splitYarnHeader(header);
      const parsedSelectors = selectors.map(yarnDescriptor);
      if (!selectors.length || parsedSelectors.some((item) => !item)) throw new Error('Malformed Yarn lockfile selector at line ' + (lineIndex + 1));
      current = { selectors, parsedSelectors, version: null, dependencies: {}, optionalDependencies: {}, peerDependencies: {} };
      entries.push(current);
      section = null;
      continue;
    }
    if (!current) continue;
    if (indent === 2) {
      const match = /^([A-Za-z][A-Za-z0-9_-]*)(?::\s*|\s+)?(.*)$/.exec(trimmed);
      if (!match) throw new Error('Malformed Yarn lockfile field at line ' + (lineIndex + 1));
      const key = match[1], rawValue = match[2] ?? '';
      if (['dependencies', 'optionalDependencies', 'peerDependencies'].includes(key) && !rawValue) {
        section = key;
        continue;
      }
      section = null;
      if (key === 'version') current.version = String(yarnScalar(rawValue));
      else if (key === 'resolution') current.resolution = String(yarnScalar(rawValue));
      continue;
    }
    if (indent >= 4 && section) {
      const [dependency, range] = yarnPair(trimmed);
      current[section][dependency] = range;
    }
  }
  if (hasBerryMetadata && hasClassicHeader) throw new Error('Contradictory Yarn lockfile generation markers');
  if (!hasBerryMetadata && !hasClassicHeader) throw new Error('Unsupported or unrecognized Yarn lockfile; expected Classic v1 header or Berry __metadata block');
  if (!entries.length) throw new Error('Yarn lockfile contains no package entries');
  return { entries, format: hasBerryMetadata ? 'berry' : 'classic' };
}

export function analyzeYarnLockfile(text) {
  const parsedLock = parseYarnLockfile(text);
  const records = [], selectors = new Map();
  for (const entry of parsedLock.entries) {
    if (!entry.version) throw new Error('Yarn package entry is missing version: ' + entry.selectors[0]);
    const names = [...new Set(entry.parsedSelectors.map((item) => item.name))];
    if (names.length !== 1) throw new Error('Yarn lock entry combines multiple package identities: ' + entry.selectors.join(', '));
    const record = { name: names[0], version: entry.version, path: 'yarn:' + entry.selectors[0], entry };
    records.push(record);
    for (const descriptor of entry.parsedSelectors) {
      const key = descriptor.name + '@' + descriptor.range;
      const existing = selectors.get(key);
      if (existing && existing !== record) throw new Error('Duplicate Yarn selector resolves to multiple entries: ' + key);
      selectors.set(key, record);
    }
  }
  const edges = [], unresolved = [];
  for (const record of records) {
    for (const [group, kind] of [['dependencies', 'runtime'], ['optionalDependencies', 'optional'], ['peerDependencies', 'peer']]) {
      for (const [dependency, range] of Object.entries(record.entry[group])) {
        const direct = selectors.get(dependency + '@' + range);
        const normalizedRange = range.startsWith('npm:') ? range.slice(4) : range;
        const matches = direct ? [direct] : records.filter((candidate) => candidate.name === dependency && (() => {
          try { return satisfies(candidate.version, normalizedRange); } catch { return false; }
        })());
        const target = matches.length === 1 ? matches[0] : null;
        if (target) edges.push({ from: record.path, to: target.path, dependency, range, kind });
        else if (!/^(?:workspace:|link:|portal:)/.test(range)) unresolved.push({ from: record.path, dependency, range, kind: matches.length > 1 ? 'ambiguous' : kind });
      }
    }
  }
  return normalizedGraph('yarn-' + parsedLock.format, records.map(({ path, name, version }) => ({ path, name, version })), edges, unresolved);
}
