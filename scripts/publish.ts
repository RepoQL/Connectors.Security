import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { setTimeout as wait } from 'node:timers/promises';
import { artifact, base, checkIndex, site } from './feed.ts';
import { output, root, run, sha256 } from './tools.ts';

const repository = 'RepoQL/Connectors.Security';

export async function verifyLive(input: ReturnType<typeof artifact>, digest: string, request = fetch) {
  async function get(path: string) {
    const response = await request(`${base}/${path}?check=${Date.now()}`,
      { cache: 'no-store', signal: AbortSignal.timeout(15_000) });
    if (!response.ok) throw Error(`${path} returned HTTP ${response.status}`);
    return response;
  }
  checkIndex(await (await get('index.json')).json(), base);
  const { versions } = await (await get(input.indexPath)).json();
  assert(Array.isArray(versions) && versions.includes(input.version), `CVE ${input.version} is not listed yet`);
  const bytes = await (await get(input.packagePath)).arrayBuffer();
  assert.equal(sha256(new Uint8Array(bytes)), digest, 'Public package checksum mismatch');
}

export async function deploy(changed: boolean, push: () => void, build: () => void, verify: () => Promise<void>,
  pause = () => wait(10_000)) {
  if (changed) push();
  else {
    // A previous attempt may have pushed the feed but failed before Pages built it.
    try { await verify(); return; }
    catch (error) { console.log('Checking for an incomplete deployment', String(error)); }
  }
  // A push using GITHUB_TOKEN does not automatically build a branch-backed Pages site.
  build();
  for (let attempt = 1; ; attempt++) {
    await pause();
    try { await verify(); return; }
    catch (error) {
      if (attempt >= 24) throw error;
      console.log('Waiting for Pages', String(error));
    }
  }
}

if (import.meta.main) {
  process.chdir(root);
  assert.equal(process.env.GITHUB_REPOSITORY, repository);
  assert.equal(process.env.GITHUB_EVENT_NAME, 'push');
  assert.equal(process.env.GITHUB_REF, 'refs/heads/main');
  assert.equal(output('git', 'rev-parse', 'HEAD'), process.env.GITHUB_SHA);
  const input = artifact('dist');
  const changed = output('git', '-C', site, 'rev-parse', 'HEAD') !== output('git', 'rev-parse', 'origin/gh-pages');
  const digest = sha256(readFileSync(join(site, input.packagePath)));
  if (changed) assert.equal(digest, input.digest);
  await deploy(changed,
    () => run('git', '-C', site, '-c', 'credential.helper=!gh auth git-credential', 'push', 'origin', 'HEAD:refs/heads/gh-pages'),
    () => run('gh', 'api', '--method', 'POST', `repos/${repository}/pages/builds`),
    () => verifyLive(input, digest));
  console.log(`Verified CVE ${input.version} at ${base}/${input.packagePath} (SHA-256 ${digest})`);
}
