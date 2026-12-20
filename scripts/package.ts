import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { basename, join, resolve } from 'node:path';
import { verifyFeed } from './feed.ts';
import { cli, output, repository, root, run, sha256 } from './tools.ts';

export function inspect(file: string, dir: string, repo: string, commit: string) {
  const entries = output('unzip', '-Z1', file).split('\n');
  const spec = entries.find(name => /^[\w.-]+\.nuspec$/.test(name));
  assert(spec, 'Missing .nuspec');
  const xml = output('unzip', '-p', file, spec);
  const id = xml.match(/<id>([\w.-]+)<\/id>/)?.[1];
  const version = xml.match(/<version>([\w.-]+)<\/version>/)?.[1];
  assert(id && version && basename(file) === `${id}.${version}.nupkg`, 'Package identity mismatch');
  const source = xml.match(/<repository\b[^>]+>/)?.[0];
  assert.equal(source?.match(/\burl="([^"]+)"/)?.[1], 'https://github.com/' + repo);
  assert.equal(source?.match(/\bcommit="([^"]+)"/)?.[1], commit);
  const files = ['manifest.yaml', 'README.md', ...readdirSync(dir, { recursive: true, encoding: 'utf8' })
    .filter(p => /^sql\/.+\.sql$|^help\/.+\.md$/.test(p))];
  const expected = ['[Content_Types].xml', '_rels/.rels', spec, 'connector/connector.wasm', ...files.map(p => 'connector/' + p)];
  assert.deepEqual(entries.sort(), expected.sort(), 'Unexpected, missing or duplicate package entries');
  run('unzip', '-tq', file);
  for (const path of files) {
    const bytes = execFileSync('unzip', ['-p', file, 'connector/' + path]);
    assert(bytes.equals(readFileSync(join(dir, path))), 'Package differs from ' + path);
  }
}

// Require a specific diagnostic so a missing fixture cannot pass for rejection of a malformed response.
function rejectBrokenAnswers(file: string, work: string, suite: string) {
  const template = JSON.parse(readFileSync(suite, 'utf8')).generations
    .find((g: {expect: {views?: object}}) => Object.keys(g.expect.views ?? {}).some(key => key.startsWith("cve_advisories('NuGet'")));
  const fixture = join(work, 'malformed.json');
  for (const [result, diagnostic] of [
    [null, 'invalid result'], [{ vulns: [{}] }, 'omitted an advisory id'],
    [{ next_page_token: 1 }, 'invalid result'], [{ error: 'unavailable' }, 'invalid result'],
  ] as const) {
    template.interactions[0].json.results = [result];
    writeFileSync(fixture, JSON.stringify({ import: 'cve://recent', generations: [template] }));
    const report = spawnSync(cli, ['connector', 'test', file, '--fixtures', fixture], { encoding: 'utf8' });
    assert.equal(report.status, 1, report.stdout + report.stderr);
    assert((report.stdout + report.stderr).includes(diagnostic), report.stdout + report.stderr);
  }
}

function build(repo: string, commit: string) {
  const dir = resolve('connectors/cve');
  const work = mkdtempSync(resolve('dist/build-'));
  try {
    const module = join(dir, 'connector.ts');
    run(cli, 'connector', 'test', module, '--fixtures', resolve('dist/fixtures/example.json'), '--workspace-out', resolve('dist/example'));
    run(cli, 'connector', 'pack', module, '--out', work, '--repository', 'https://github.com/' + repo, '--commit', commit);
    const packages = readdirSync(work).filter(name => name.endsWith('.nupkg'));
    assert.equal(packages.length, 1);
    const file = join(work, packages[0]);
    inspect(file, dir, repo, commit);
    const digest = sha256(readFileSync(file));
    const suites = readdirSync(dir).filter(name => /^suite(?:\.[\w-]+)?\.json$/.test(name)).sort();
    assert(suites.includes('suite.json') && suites.includes('suite.kev.json'));
    for (const name of suites) run(cli, 'connector', 'test', file, '--fixtures', join(dir, name));
    run(cli, 'connector', 'test', file, '--fixtures', resolve('dist/fixtures/safety.json'));
    rejectBrokenAnswers(file, work, join(dir, 'suite.json'));
    assert.equal(sha256(readFileSync(file)), digest);
    const dest = resolve('dist', basename(file));
    writeFileSync(dest, readFileSync(file), { flag: 'wx' });
    return digest + '  ' + basename(file);
  } finally { rmSync(work, { recursive: true, force: true }); }
}

if (import.meta.main) {
  process.chdir(root);
  assert.equal(process.argv.length, 2, 'Usage: node scripts/package.ts');
  const repo = repository();
  const commit = output('git', 'rev-parse', 'HEAD');
  assert(!output('git', 'status', '--porcelain', '--untracked-files=all', '--', 'connectors'), 'Commit connector changes before packaging');
  mkdirSync('dist', { recursive: true });
  assert(!readdirSync('dist').some(p => p.endsWith('.nupkg')), 'Move previous packages out of dist first');
  run(process.execPath, 'connectors/cve/suite.gen.mjs');
  run('git', 'diff', '--exit-code', 'HEAD', '--', 'connectors');
  const sums = [build(repo, commit)];
  // Exercise the same NuGet writer as the manual deployment, entirely on disk.
  const probe = mkdtempSync(resolve('dist/preview-'));
  try {
    const base = 'https://example.org/preview';
    for (const line of sums) {
      const name = line.split('  ')[1];
      run(cli, 'connector', 'publish', resolve('dist', name), '--feed', probe, '--url', base);
    }
    verifyFeed(probe, base, sums.map(line => line.slice(0, 64)));
  } finally { rmSync(probe, { recursive: true, force: true }); }
  writeFileSync('dist/SHA256SUMS', sums.sort().join('\n') + '\n');
}
