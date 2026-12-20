# RepoQL security connectors

[![Verify security connectors](https://github.com/RepoQL/Connectors.Security/actions/workflows/verify.yml/badge.svg)](https://github.com/RepoQL/Connectors.Security/actions/workflows/verify.yml)

**Which advisories should we investigate first?** The [CVE connector](connectors/cve) puts NVD records, CISA’s known exploitation evidence, FIRST’s daily EPSS scores and MITRE weaknesses beside your code in [RepoQL](https://github.com/RepoQL/RepoQL).

## Start with known exploitation

Install the package, review the permissions and choose one import.

```sh
rql connector install RepoQL.Connectors.Cve --source https://repoql.github.io/Connectors.Security/index.json
rql import cve://kev
```

| Import | Coverage |
| --- | --- |
| `cve://kev` | CVEs that NVD marks as listed in CISA’s Known Exploited Vulnerabilities catalog |
| `cve://recent` | The same catalog plus CVEs published in the last 30 days. Older entries leave on the weekly refresh. |

Once the import settles, ask your agent to find the affected products, read the published version ranges and cite the source records.

```sql
SELECT id, product, severity, kev_added, uri
FROM cve_known_exploited
ORDER BY kev_added DESC, id
LIMIT 10;
```

## Check dependencies

Start with this local preview. Review the names before making a live request. A private package can appear under a public registry address, especially for NuGet, Maven and Go.

```sql
SELECT DISTINCT osv_ecosystem, osv_package, osv_version, unchecked
FROM cve_dependency_questions('file:///**');
```

After review, `cve_dependency_findings('file:///**')` sends eligible package ecosystems, names and versions to OSV. Read `cve_dependency_unchecked('file:///**')` alongside it for gaps. A matching version still needs a reachability check in the code.

## Upgrading

The repository moved from `RepoQL/RepoQL.Connectors`. Change saved feed URLs to [the security feed](https://repoql.github.io/Connectors.Security/index.json). The package ID and import URIs stay the same.

New versions publish automatically after verification on `main`. **CVE 1.5.1** adds [local triage](connectors/cve/help/asking.md) and makes model classification opt-in. Earlier versions can use plan credits automatically. See [the install guide](connectors/cve#install) for the permissions and upgrade settings.

[Try the offline example](CONTRIBUTING.md) · [Read the connector](connectors/cve/connector.ts) · [MIT license](LICENSE)
