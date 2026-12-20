import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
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
