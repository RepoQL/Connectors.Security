-- Triage one import offline, e.g. cve_triage('cve://recent/'). Known exploitation comes first, then the highest EPSS probability within each group. A missing score is NULL. Check score_date for freshness and read uri for evidence. Neither a high score nor a KEV entry proves this software is deployed or reachable.
macro (root) table
SELECT v.id, v.known_exploited, v.kev_added, v.kev_due, v.severity, v.cvss_score,
       TRY_CAST(s.epss AS DOUBLE) AS epss, TRY_CAST(s.percentile AS DOUBLE) AS percentile,
       TRY_CAST(s.date AS DATE) AS score_date, v.vendor, v.product, v.attack_vector, v.code_execution,
       v.modified, v.headline, v.uri
FROM cve_vulnerabilities AS v
LEFT JOIN cve_epss(root) AS s ON s.cve = v.id
WHERE starts_with(v.uri, root) AND v.status <> 'Rejected'
ORDER BY v.known_exploited DESC, epss DESC NULLS LAST, v.cvss_score DESC NULLS LAST, v.id
