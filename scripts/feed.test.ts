import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test, { type TestContext } from 'node:test';
import { artifact, base, stage } from './feed.ts';
import { deploy, verifyLive } from './publish.ts';
import { sha256 } from './tools.ts';

const head = 'a'.repeat(40);
const service = { resources: [{ '@type': 'PackageBaseAddress/3.0.0', '@id': base + '/flatcontainer/' }] };

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'repoql-feed-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const name = 'RepoQL.Connectors.Cve.1.5.1.nupkg';
  const bytes = Buffer.from('verified package');
  writeFileSync(join(dir, name), bytes);
  writeFileSync(join(dir, 'SHA256SUMS'), sha256(bytes) + '  ' + name + '\n');
  const input = artifact(dir);
  const feed = join(dir, 'site');
  function write(path: string, content: string | Buffer) {
    mkdirSync(dirname(join(feed, path)), { recursive: true });
    writeFileSync(join(feed, path), content);
  }
  const previous = ['1.0.0', '1.0.1', '1.1.0', '1.2.0', '1.3.0', '1.4.0', '1.4.1', '1.5.0'];
  const list = (versions: string[]) => write(input.indexPath, JSON.stringify({ versions }));
  write('index.json', JSON.stringify(service));
  for (const v of previous) write(input.packagePath.replaceAll(input.version, v), v);
  list(previous);
  function append() {
    write(input.packagePath, bytes);
    write(input.specPath, `<repository type="git" commit="${head}"/>`);
    list([...previous, input.version]);
  }
  const apply = (publish = append) => stage(feed, input, head, () => false, publish);
  return { dir, input, feed, previous, bytes, write, list, append, apply };
}

test('append the tested package and keep every earlier version', t => {
  const { feed, input, previous, apply } = fixture(t);
  apply();
  const { versions } = JSON.parse(readFileSync(join(feed, input.indexPath), 'utf8'));
  assert.deepEqual(versions, [...previous, input.version]);
  for (const v of previous)
    assert.equal(readFileSync(join(feed, input.packagePath.replaceAll(input.version, v)), 'utf8'), v);
});

test('reject damaged or ambiguous build artifacts', t => {
  const { dir, input } = fixture(t);
  writeFileSync(input.file, 'other');
  assert.throws(() => artifact(dir), /Checksum mismatch/);
  writeFileSync(join(dir, 'other.nupkg'), 'other');
  assert.throws(() => artifact(dir), /one tested CVE/);
});

test('rebuilt archive for the same source keeps the first package, changed source requires a new version', t => {
  const { apply, feed, input } = fixture(t);
  apply();
  const next = { ...input, digest: 'b'.repeat(64) };
  stage(feed, next, 'b'.repeat(40), commit => commit === head, () => assert.fail('overwrote package'));
  assert.equal(sha256(readFileSync(join(feed, input.packagePath))), input.digest);
  assert.throws(() => apply(), /Raise package.version/);
});

test('refuse loss of history, wrong package bytes, wrong commit or an old service URL', t => {
  const { input, append, apply, write, list, feed, previous } = fixture(t);
  function reject(path: string, content: string, error: RegExp) {
    assert.throws(() => apply(() => { append(); write(path, content); }), error);
    rmSync(join(feed, dirname(input.packagePath)), { recursive: true });
    list(previous);
  }
  reject(input.indexPath, JSON.stringify({ versions: [input.version] }), /Version index/);
  reject(input.packagePath, 'changed', /verified artifact/);
  reject(input.specPath, `<repository commit="${'f'.repeat(40)}"/>`, /different commit/);
  write('index.json', JSON.stringify({ resources: [] }));
  assert.throws(() => apply(), /different feed/);
});

test('public checks require a working service index, a listing and matching download bytes', async t => {
  const { input, bytes } = fixture(t);
  const pages = new Map<string, string | Buffer>([
    ['index.json', JSON.stringify(service)],
    [input.indexPath, JSON.stringify({ versions: [] })],
  ]);
  const check = () => verifyLive(input, input.digest, async url => {
    const body = pages.get(String(url).split('?')[0].slice(base.length + 1));
    return body ? new Response(body) : new Response(null, { status: 404 });
  });
  await assert.rejects(check(), /not listed/);
  pages.set(input.indexPath, JSON.stringify({ versions: [input.version] }));
  await assert.rejects(check(), /404/);
  pages.set(input.packagePath, 'wrong');
  await assert.rejects(check(), /checksum mismatch/);
  pages.set(input.packagePath, bytes);
  await check();
});

test('push once and wait for Pages, skip live versions, repair incomplete builds', async () => {
  async function attempts(changed: boolean, stale: boolean) {
    const calls: string[] = [];
    await deploy(changed, () => calls.push('push'), () => calls.push('build'), async () => {
      calls.push('verify');
      if (stale) { stale = false; throw Error('not live yet'); }
    }, async () => {});
    return calls;
  }
  assert.deepEqual(await attempts(true, true), ['push', 'build', 'verify', 'verify']);
  assert.deepEqual(await attempts(false, false), ['verify']);
  assert.deepEqual(await attempts(false, true), ['verify', 'build', 'verify']);
});

test('a rejected push stops before a Pages build', async () => {
  await assert.rejects(deploy(true, () => { throw Error('branch advanced'); },
    () => assert.fail('unexpected build'), async () => assert.fail('unexpected check')), /branch advanced/);
});
