# Working on security connectors

Use the [pinned Node version](.node-version) and [RepoQL CLI](scripts/repoql.lock.json). No npm install, account or API credentials are required.

## Reproduce a query offline

```sh
node connectors/cve/suite.gen.mjs
rql connector test connectors/cve/connector.ts --fixtures dist/fixtures/example.json --workspace-out dist/example
```

Read `dist/example/workspace/overview.md`. Find CVE-2021-44228 and follow its link to CWE-400. The example uses captured responses split across pages. It supplies no model answers, so an unexpected inference call fails the run.

| If you change | Check |
| --- | --- |
| [Fetch and render](connectors/cve/connector.ts) | The modification watermark advances only after the whole NVD listing. Unseen records can leave after a complete full pass. Re-render links when a weakness arrives or leaves. |
| [SQL](connectors/cve/sql) | Preserve unknowns, include source URIs and distinguish local queries from calls to OSV. Test CSV queries against a settled import. The fixture runner blocks file reads inside SQL. |
| [Fixtures](connectors/cve/fixtures) | Record provenance. Edit [the generator](connectors/cve/suite.gen.mjs), run it and commit both regenerated suites. The example and failure cases in `dist/fixtures` reuse the same records. |
| [Manifest](connectors/cve/manifest.yaml) | Keep grants narrow. Change `recordsVersion` only when stored records require a refetch. Use a new package version for a new release. |

## Verify a committed change

```sh
node --test scripts/*.test.ts
node scripts/package.ts
```

Use a clean checkout with no older packages in `dist/`. Verification checks the fixture generator, runs the source example, packs the connector, inspects the NuGet metadata and contents, replays the suites against the compiled package and tests the feed on disk. The artifact contains the tested package and `SHA256SUMS`.

## Publish on merge

Raise `package.version` in [the manifest](connectors/cve/manifest.yaml) when changing the packaged connector, SQL, help or README. A pull request rehearses the update against a local copy of the current feed. Only a verified push to `main` can publish.

CI downloads the tested package, checks its SHA-256 digest and commit, then appends it to `gh-pages`. It requests a Pages build and verifies the [service index](https://repoql.github.io/Connectors.Security/index.json), [version list](https://repoql.github.io/Connectors.Security/flatcontainer/repoql.connectors.cve/index.json) and public download. Keep Pages configured to serve the root of `gh-pages`.

A merge that only changes tests or repository docs leaves existing packages untouched. If publishing fails, rerun the failed job on the original `main` push. It can retry a Pages build after a successful push without replacing the published package.
