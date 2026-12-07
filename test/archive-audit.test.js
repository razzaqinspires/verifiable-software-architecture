import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { gzipSync } from 'node:zlib';
import { inspectTarArchive, auditArchives } from '../src/archive-audit.js';

function octal(value, width) { return Buffer.from(value.toString(8).padStart(width - 1, '0') + '\0'); }
function header(name, size, type = '0', link = '') {
  const h = Buffer.alloc(512);
  Buffer.from(name).copy(h, 0);
  octal(0o644, 8).copy(h, 100); octal(0, 8).copy(h, 108); octal(0, 8).copy(h, 116);
  octal(size, 12).copy(h, 124); octal(0, 12).copy(h, 136);
  h.fill(32, 148, 156); h[156] = type.charCodeAt(0); Buffer.from(link).copy(h, 157);
  Buffer.from('ustar\0').copy(h, 257); Buffer.from('00').copy(h, 263);
  let sum = 0; for (const byte of h) sum += byte;
  octal(sum, 8).copy(h, 148);
  return h;
}
function tar(entries) {
  const chunks = [];
  for (const entry of entries) {
    const data = Buffer.from(entry.data ?? '');
    chunks.push(header(entry.name, data.length, entry.type ?? '0', entry.link ?? ''));
    if (data.length) chunks.push(data);
    const padding = (512 - data.length % 512) % 512;
    if (padding) chunks.push(Buffer.alloc(padding));
  }
  chunks.push(Buffer.alloc(1024));
  return Buffer.concat(chunks);
}
async function fixture(t, ext, bytes) {
  const root = await mkdtemp(path.join(tmpdir(), 'vsa-archive-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  await mkdir(path.join(root, 'vendor'));
  const filename = path.join(root, 'vendor', 'package' + ext);
  await writeFile(filename, bytes);
  return { root, filename, relative: 'vendor/package' + ext };
}
test('inspects a valid plain tar without extracting it', async (t) => {
  const f = await fixture(t, '.tar', tar([{ name: 'package/package.json', data: '{}' }, { name: 'package/lib/index.js', data: 'module' }]));
  const result = await inspectTarArchive(f.filename);
  assert.equal(result.valid, true); assert.equal(result.entries, 2); assert.equal(result.files, 2);
});
test('inspects a gzip-compressed tar archive', async (t) => {
  const f = await fixture(t, '.tgz', gzipSync(tar([{ name: 'package/a.txt', data: 'abc' }])));
  const result = await inspectTarArchive(f.filename);
  assert.equal(result.format, 'tar+gzip'); assert.equal(result.expandedBytes, 3);
});
test('rejects parent traversal paths', async (t) => {
  const f = await fixture(t, '.tar', tar([{ name: '../escape.txt', data: 'x' }]));
  await assert.rejects(() => inspectTarArchive(f.filename), /traversal/);
});
test('rejects absolute archive paths', async (t) => {
  const f = await fixture(t, '.tar', tar([{ name: '/etc/passwd', data: 'x' }]));
  await assert.rejects(() => inspectTarArchive(f.filename), /Absolute/);
});
test('rejects symlinks that escape extraction root', async (t) => {
  const f = await fixture(t, '.tar', tar([{ name: 'package/link', type: '2', link: '../../outside' }]));
  await assert.rejects(() => inspectTarArchive(f.filename), /escapes extraction root/);
});
test('rejects unsupported device and special entry types', async (t) => {
  const f = await fixture(t, '.tar', tar([{ name: 'package/device', type: '3' }]));
  await assert.rejects(() => inspectTarArchive(f.filename), /Unsupported tar entry type/);
});
test('rejects duplicate archive member paths', async (t) => {
  const f = await fixture(t, '.tar', tar([{ name: 'package/a', data: '1' }, { name: 'package/a', data: '2' }]));
  await assert.rejects(() => inspectTarArchive(f.filename), /Duplicate archive path/);
});
test('rejects invalid header checksum', async (t) => {
  const bytes = tar([{ name: 'package/a', data: 'x' }]); bytes[0] ^= 1;
  const f = await fixture(t, '.tar', bytes);
  await assert.rejects(() => inspectTarArchive(f.filename), /checksum mismatch/);
});
test('rejects missing end-of-archive blocks', async (t) => {
  const f = await fixture(t, '.tar', header('package/a', 0));
  await assert.rejects(() => inspectTarArchive(f.filename), /end-of-archive/);
});
test('enforces expanded size limit', async (t) => {
  const f = await fixture(t, '.tar', tar([{ name: 'package/a', data: '12345' }]));
  await assert.rejects(() => inspectTarArchive(f.filename, { maxTotalBytes: 4 }), /expanded-size limit/);
});
test('audit writes a machine-readable report and rejects unsafe artifact paths', async (t) => {
  const f = await fixture(t, '.tar', tar([{ name: 'package/a', data: 'x' }]));
  const result = await auditArchives(f.root, [f.relative, '../outside.tar']);
  assert.equal(result.report.summary.valid, 1);
  assert.equal(result.report.summary.failed, 1);
  assert.equal(result.report.artifacts[1].status, 'unsafe-path');
});
test('enforces compressed archive size limit before parsing', async (t) => {
  const f = await fixture(t, '.tar', tar([{ name: 'package/a', data: 'x' }]));
  await assert.rejects(() => inspectTarArchive(f.filename, { maxCompressedBytes: 1 }), /Compressed archive size limit/);
});
test('rejects gzip data with a plain tar extension', async (t) => {
  const f = await fixture(t, '.tar', gzipSync(tar([{ name: 'package/a', data: 'x' }])));
  await assert.rejects(() => inspectTarArchive(f.filename), /must use/);
});
