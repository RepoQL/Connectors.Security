---
description: "Check published vulnerabilities and dependency advisories. cve_triage(root) ranks local evidence. Preview package names before any live OSV lookup."
---

## Capsule: cve

For a security review, read `overview.md` under the imported `cve://kev/` or `cve://recent/` root. Query `cve_triage('cve://recent/')` with that root for known exploitation and dated EPSS scores. Follow `uri` to the affected products and fixes. Check the installed version and reachability separately.

Preview `cve_dependency_questions('file:///**')` locally. Review private names before calling `cve_dependency_findings`. It sends package coordinates to OSV. Include `cve_dependency_unchecked` when reporting coverage.
