---
name: nigredo-nuclei
description: >-
  Nigredo's two nuclei passes — the web-template pass and the nuclei_network service pass (tcp +
  javascript against redis/mongo/pg/etc.) — plus subdomain takeover. Use when running/validating a
  nuclei stage or debugging 0 findings against a known-vulnerable service.
---
# Nigredo nuclei passes
- **Web pass** (`nuclei`): web vuln templates against the in-scope web pool (`urls.txt`); runs at
  `-rl 150` (not reported broken). Needs templates installed.
- **nuclei_network** (`run_nuclei_network(tc, auth_endpoints, outdir)`): `nuclei -type tcp,javascript
  -l targets -jsonl -silent -o out -rl <50> -timeout 10 -retries 1` against the classified
  auth_surface services. The **javascript** protocol templates are the service-unauth checks
  (`exposed-redis`, `redis-default-logins`, `mongodb-unauth`, …); `-type tcp` alone misses them.
  Dedicated `-rl 50` default + halving throttled-retry — see nigredo-pacing.
- **takeover** (recon1): nuclei takeover templates against discovered subdomains.

**0-findings debug ladder** (against a known-unauth service): (1) templates installed?
(`~/.nuclei-templates`; `nuclei -update-templates` or clone the repo). (2) the flag — nuclei v3 wants
`-jsonl`, NOT the removed `-json` (which exits in ~0.076s, silently "0"); confirm the returncode.
(3) the RATE — a flat high `-rl` floods a small target and starves the js templates (false 0); drop to
~50. (4) only THEN suspect the selector. Box-proven: `-rl 150→0`, `-rl 50→15` incl. redis+mongo unauth.
