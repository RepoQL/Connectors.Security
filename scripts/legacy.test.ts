import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { seedFeed, verifyFeed } from './feed.ts';

test('preserve all eight older versions and refuse an overwrite or missing package', t => {
  const dir = mkdtempSync(join(tmpdir(), 'security-feed-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const feed = join(dir, 'feed');
  const base = 'https://example.org/security';
  const files = join(dir, 'flatcontainer', 'repoql.connectors.cve');
  const versions = ['1.0.0', '1.0.1', '1.1.0', '1.2.0', '1.3.0', '1.4.0', '1.4.1', '1.5.0'];
  writeFileSync(join(dir, 'index.json'), JSON.stringify({ resources: [
    { '@type': 'PackageBaseAddress/3.0.0', '@id': base + '/flatcontainer/' },
  ] }));
  for (const version of versions) {
    mkdirSync(join(files, version), { recursive: true });
    writeFileSync(join(files, version, 'repoql.connectors.cve.' + version + '.nupkg'), version);
  }
  writeFileSync(join(files, 'index.json'), JSON.stringify({ versions }));
  assert.throws(() => seedFeed(dir, feed, ['RepoQL.Connectors.Cve.1.5.0.nupkg']), /Already published/);
  const hashes = seedFeed(dir, feed, ['RepoQL.Connectors.Cve.1.5.1.nupkg']);
  assert.equal(hashes.length, 8);
  verifyFeed(feed, base, hashes);
  rmSync(join(files, '1.4.1'), { recursive: true });
  assert.throws(() => seedFeed(dir, feed, []), /ENOENT/);
});
