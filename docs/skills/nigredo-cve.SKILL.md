---
name: nigredo-cve
description: >-
  Nigredo CVE mapping — cvemap (and optional vulnx) turn discovered tech/versions into known CVEs for
  the report. Use when running the final CVE stage or reading the vuln view.
---
# Nigredo CVE mapping
- **cvemap** (final stage) maps the tech + versions fingerprinted upstream (httpx tech-detect, service
  banners, JS libs) to known CVEs, enriching the report's vulnerability view. **vulnx** is an optional
  add. These are catalog lookups on already-discovered versions — not active exploitation.
- A reported CVE is only as good as the version evidence: a vendored-lib CVE may not be reachable (see
  nigredo-crawl); confirm the affected code path before calling it exploitable (nigredo-interpret).
