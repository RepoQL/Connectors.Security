// Rehearse the same append on PRs that the publisher performs after a merge.
import assert from 'node:assert/strict';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { cli, output, root, run, sha256 } from './tools.ts';

export const base = 'https://repoql.github.io/Connectors.Security';
export const site = resolve(root, 'dist/site');
const id = 'repoql.connectors.cve';
const indexPath = `flatcontainer/${id}/index.json`;
const source = ['connectors/cve/connector.ts', 'connectors/cve/manifest.yaml',
  'connectors/cve/README.md', 'connectors/cve/sql', 'connectors/cve/help'];

export function artifact(dir: string) {
  const files = readdirSync(dir).filter(name => name.endsWith('.nupkg'));
  assert.equal(files.length, 1, 'Expected the one tested CVE package');
  const name = files[0];
  const match = /^RepoQL\.Connectors\.Cve\.(\d+\.\d+\.\d+(?:-[\w.-]+)?)\.nupkg$/.exec(name);
  assert(match, 'Unexpected package ' + name);
  const file = join(dir, name);
  const digest = sha256(readFileSync(file));
  assert.equal(readFileSync(join(dir, 'SHA256SUMS'), 'utf8'), digest + '  ' + name + '\n', 'Checksum mismatch');
  const version = match[1].toLowerCase();
  const folder = `flatcontainer/${id}/${version}`;
  return { file, digest, version, indexPath, packagePath: `${folder}/${name.toLowerCase()}`, specPath: `${folder}/${id}.nuspec` };
}

export function checkIndex(index: { resources: Record<string, string>[] }, url: string) {
  assert(index.resources.some(r => r['@type'] === 'PackageBaseAddress/3.0.0' && r['@id'] === url + '/flatcontainer/'),
    'Service index points at a different feed');
}

export function verifyFeed(feed: string, url: string, expected: string[]) {
  checkIndex(JSON.parse(readFileSync(join(feed, 'index.json'), 'utf8')), url);
  const found = readdirSync(join(feed, 'flatcontainer'), { recursive: true, encoding: 'utf8' })
    .filter(p => p.endsWith('.nupkg')).map(p => sha256(readFileSync(join(feed, 'flatcontainer', p))));
  assert.deepEqual(found.sort(), [...expected].sort(), 'Feed contents differ from packages');
}

function versions(feed: string): string[] {
  const { versions } = JSON.parse(readFileSync(join(feed, indexPath), 'utf8'));
  assert(Array.isArray(versions) && versions.length && versions.every(v => /^[\w.-]+$/.test(v) && !v.startsWith('.')));
  assert.equal(new Set(versions).size, versions.length, 'Duplicate versions');
  return versions;
}

function provenance(path: string) {
  const commit = readFileSync(path, 'utf8').match(/<repository\b[^>]*\bcommit="([a-f0-9]{40})"/)?.[1];
  assert(commit, 'Missing package commit in ' + path);
  return commit;
}

export function stage(feed: string, input: ReturnType<typeof artifact>, head: string,
  sameSource: (commit: string) => boolean, append: () => void) {
  const before = versions(feed);
  const spec = join(feed, input.specPath);
  const file = join(feed, input.packagePath);
  const hashes = before.map(v => sha256(readFileSync(join(feed, 'flatcontainer', id, v, `${id}.${v}.nupkg`))));
  verifyFeed(feed, base, hashes);
  if (before.includes(input.version)) {
    // The nuspec embeds the Git SHA, so even a docs-only merge can produce different archive bytes.
    assert(sameSource(provenance(spec)), `CVE ${input.version} is already published. Raise package.version for changed connector files.`);
    console.log(`CVE ${input.version} is already published. Keeping the original bytes.`);
    return;
  }
  assert(!existsSync(file) && !existsSync(spec), 'Unlisted package files already exist');
  append();
  assert.equal(sha256(readFileSync(file)), input.digest, 'Staged package differs from the verified artifact');
  assert.equal(provenance(spec), head, 'Staged package belongs to a different commit');
  assert.deepEqual(versions(feed).sort(), [...before, input.version].sort(), 'Version index lost or gained an unexpected version');
  verifyFeed(feed, base, [...hashes, input.digest]);
}

if (import.meta.main) {
  process.chdir(root);
  const input = artifact('dist');
  const head = output('git', 'rev-parse', 'HEAD');
  assert.equal(head, process.env.GITHUB_SHA);
  run('git', 'worktree', 'add', '--detach', site, 'origin/gh-pages');
  stage(site, input, head,
    commit => output('git', 'diff', '--name-only', commit, head, '--', ...source) === '',
    () => run(cli, 'connector', 'publish', resolve(input.file), '--feed', site));
  const paths = [input.indexPath, input.packagePath, input.specPath];
  run('git', '-C', site, 'add', '--force', '--', ...paths);
  run('git', '-C', site, 'diff', '--exit-code', '--stat');
  if (output('git', '-C', site, 'diff', '--cached', '--name-only')) {
    run('git', '-C', site, '-c', 'user.name=github-actions[bot]',
      '-c', 'user.email=41898282+github-actions[bot]@users.noreply.github.com',
      'commit', '-m', `Publish CVE ${input.version} from ${head}`, '--', ...paths);
  }
}
