import { createHash } from 'node:crypto';
import { lstat, readdir, readFile, mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
export const FORMAT = 'vsa-attestation/v1';
const EXCLUDED = new Set(['.git', 'node_modules', '.vsa']);
export const sha256 = data => createHash('sha256').update(data).digest('hex');
async function collectFiles(root, relative = '') {
  const entries = await readdir(path.join(root, relative), { withFileTypes: true });
  const files = [];
  entries.sort((a,b) => a.name.localeCompare(b.name, 'en'));
  for (const entry of entries) {
    if (!relative && EXCLUDED.has(entry.name)) continue;
    const rel = path.posix.join(relative.split(path.sep).join('/'), entry.name);
    const full = path.join(root, rel);
    const info = await lstat(full);
    if (info.isSymbolicLink()) throw new Error(`Symbolic links are not supported in v0.1: ${rel}`);
    if (info.isDirectory()) files.push(...await collectFiles(root, rel));
    else if (info.isFile()) files.push(rel.split(path.sep).join('/'));
  }
  return files;
}
export async function snapshotDirectory(directory) {
  const root = path.resolve(directory);
  const paths = await collectFiles(root);
  const entries = [];
  for (const file of paths) {
    const content = await readFile(path.join(root, file));
    entries.push({ path: file, sha256: sha256(content), size: content.length });
  }
  entries.sort((a,b) => a.path.localeCompare(b.path, 'en'));
  const canonical = entries.map(({path:p, sha256:d, size}) => `${d} ${size} ${p}\n`).join('');
  return { entries, rootDigest: sha256(canonical) };
}
export async function createAttestation(directory, output = '.vsa/attestation.json') {
  const root = path.resolve(directory), snapshot = await snapshotDirectory(root);
  const attestation = { format: FORMAT, algorithm: 'sha256', subject: '.', createdAt: new Date().toISOString(), fileCount: snapshot.entries.length, rootDigest: snapshot.rootDigest, entries: snapshot.entries };
  const destination = path.resolve(root, output);
  await mkdir(path.dirname(destination), { recursive: true });
  await writeFile(destination, `${JSON.stringify(attestation, null, 2)}\n`);
  return { attestation, destination };
}
export async function verifyAttestation(directory, attestationPath = '.vsa/attestation.json') {
  const root = path.resolve(directory);
  const attestation = JSON.parse(await readFile(path.resolve(root, attestationPath), 'utf8'));
  if (attestation.format !== FORMAT || attestation.algorithm !== 'sha256' || !Array.isArray(attestation.entries)) throw new Error('Unsupported or malformed attestation');
  const current = await snapshotDirectory(root);
  const expected = new Map(attestation.entries.map(e => [e.path,e]));
  const actual = new Map(current.entries.map(e => [e.path,e]));
  const changed=[], missing=[], added=[];
  for (const [file, old] of expected) { const now=actual.get(file); if (!now) missing.push(file); else if (now.sha256!==old.sha256 || now.size!==old.size) changed.push(file); }
  for (const file of actual.keys()) if (!expected.has(file)) added.push(file);
  const valid = attestation.rootDigest===current.rootDigest && attestation.fileCount===current.entries.length && !changed.length && !missing.length && !added.length;
  return { valid, expectedRootDigest:attestation.rootDigest, actualRootDigest:current.rootDigest, changed, missing, added };
}
