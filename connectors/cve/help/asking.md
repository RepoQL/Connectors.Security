---
description: "cve_triage(root), cve_in_range(product, version) and cve_dependency_questions(files) for vulnerability review and coverage."
---

# Which advisories deserve a closer look?

Use the exact root you imported, including its final slash. The two imports overlap. Selecting one root keeps every CVE paired with its own score file.

```sql
SELECT id, known_exploited, epss, score_date, severity, product, uri
FROM cve_triage('cve://recent/')
LIMIT 20;
```

This query reads the local index. CISA’s known exploitation evidence comes first, then EPSS probability within each group. A missing score stays null. Check each date, especially during a refresh. Open `uri` for products, version ranges, scorers and fixes. Cite the CVE ID as well as the URI because a revised score or classification can move a file.

## Does a record cover a particular release?

```sql
SELECT id, product, range, in_range, first_unaffected, product_uri
FROM cve_in_range('log4j', '2.14.1');
```

Read every matching range. A suffix or a list of separate fixed release lines can produce `cannot tell`. Verify against the upstream advisory before recommending a fix.

## What would leave this workspace?

```sql
SELECT DISTINCT osv_ecosystem, osv_package, osv_version, unchecked
FROM cve_dependency_questions('file:///**');
```

Review the preview locally. Public addresses can still name private packages. If the scope is appropriate, `cve_dependency_findings('file:///**')` checks eligible names and versions live with OSV. Its advisory IDs may be GHSA IDs. Keep minimum pins distinct from installed versions, report `cve_dependency_unchecked('file:///**')` and trace actual use in code before describing impact.

[File layout, columns and source limitations](layout.md)
