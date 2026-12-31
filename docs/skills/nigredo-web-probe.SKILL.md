---
name: nigredo-web-probe
description: >-
  Nigredo web probing + crawl that build the in-scope web pool: httpx fingerprint, katana crawl, and
  gau passive URL mining. Use when running/debugging the httpx/katana/gau stages or an empty web pool.
---
# Nigredo web-probe
- **httpx** confirms live web URLs + fingerprints: `-json -silent -sc -location -title -fhr -cdn
  -tech-detect -ports 80,443,8080,8443,8000,8008,8888,3000,5000,7001,9000,9090,81,4443,9443 -threads 50
  -timeout 10 -retries 2`, fed the in-scope FQDNs → `urls.txt` (the pool nuclei/ffuf/api stages consume).
- **katana** crawls the confirmed URLs (`-d 2 -fs rdn -jc -silent`) for more endpoints.
- **gau** mines passive historical URLs (Wayback / Common Crawl / OTX / URLScan) for the recon DOMAINS
  (not an active scan) — `--threads 5 --subs`. This is also the only place Wayback is tapped by default;
  for origin/subdomain discovery from Wayback CDX see nigredo-origin / nigredo-subdomains.
If httpx yields 0 in-scope URLs, the whole active web chain skips — check the scope guard + that nmap
classified web ports (nigredo-portscan).
