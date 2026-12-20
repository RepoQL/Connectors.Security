import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { assets } from './draft.ts';
import { install } from './runtime.ts';
import { sha256 } from './tools.ts';

test('only the pinned runtime can be written', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'repoql-runtime-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const pin = { version: '2.0.0', 'linux-x64': sha256(Buffer.from('expected')) };
  await assert.rejects(install(pin, dir, async () => new Response('different')), /digest/);
  await assert.rejects(install(pin, dir, async () => new Response(null, {status: 404})), /404/);
  assert.deepEqual(readdirSync(dir), []);
  const path = await install(pin, dir, async () => new Response('expected'));
  assert.equal(readFileSync(path, 'utf8'), 'expected');
});

test('draft assets must match the entire checksum file and share one version', t => {
  const dir = mkdtempSync(join(tmpdir(), 'repoql-draft-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const version = '1.0.0-preview.1';
  const name = 'RepoQL.Connectors.Cve.' + version + '.nupkg';
  const file = join(dir, name);
  const sums = join(dir, 'SHA256SUMS');
  assert.throws(() => assets(dir), /Missing packages/);
  writeFileSync(file, 'package');
  writeFileSync(sums, sha256(readFileSync(file)) + '  ' + name + '\n');
  assert.deepEqual(assets(dir), { version, paths: [file, sums] });
  writeFileSync(file, 'changed');
  assert.throws(() => assets(dir), /Checksums differ/);
  writeFileSync(join(dir, 'Other.2.0.0.nupkg'), 'other');
  assert.throws(() => assets(dir), /versions differ/);
});
