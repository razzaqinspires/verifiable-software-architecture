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
      dependencies: { ...item.dependencies, ...item.optionalDependencies },
      peerDependencies: item.peerDependencies ?? {},
      peerDependenciesMeta: item.peerDependenciesMeta ?? {},
    });
  }
  const edges = [];
  const unresolved = [];
  for (const record of records.values()) {
    for (const [dependency, range] of Object.entries(record.dependencies)) {
      const targetPath = resolvePackagePath(record.path, dependency, records);
      if (targetPath) edges.push({ from: record.path, to: targetPath, dependency, range, kind: 'runtime' });
      else unresolved.push({ from: record.path, dependency, range, kind: 'runtime' });
    }
    for (const [dependency, range] of Object.entries(record.peerDependencies)) {
      if (Object.hasOwn(record.dependencies, dependency)) continue;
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
