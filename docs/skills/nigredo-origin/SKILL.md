---
name: nigredo-origin
description: >-
  Nigredo origin-IP leak detection — find the real server behind a CDN/WAF via crt.sh, SecurityTrails
  historical DNS, VirusTotal passive-DNS, Wayback CDX, and a favicon/cert pivot. Use when running the
  origin stage or hunting a Cloudflare-bypass origin.
---
# Nigredo origin-leak
`origin_tool.process_domain(domain, outdir, *, securitytrails_key="", virustotal_key="", validate=False)`.
Correlates, DISCOVERY-ONLY:
- **crt.sh** CT-log SANs (free) — sibling hostnames, sometimes a bare origin.
- **SecurityTrails** historical-A `/v1/history/{d}/dns/a` (header `APIKEY`, **1 credit**) — the money
  source: IPs the domain resolved to BEFORE it went behind the CDN (crt.sh + current DNS miss these).
- **VirusTotal** `/api/v3/domains/{d}/resolutions` (header `x-apikey`, **free**) — passive-DNS corroboration.
- **Wayback CDX** host extraction (free) + **Shodan InternetDB** enrich (keyless).
- **Cloudflare-range classification** — tags each candidate CDN vs non-CDN; a non-CDN historical IP is a
  likely real origin.

Output IPs are tagged **DISCOVERED-NOT-SCANNED** — report them, never actively probe (`_curl_validate`
is `validate=False` by default; turning it on bypasses the CDN to hit the origin directly — opt-in only).
Complements the **favicon**-hash → Shodan pivot (`http.favicon.hash:`). Costs 1 ST credit/domain —
steward it (nigredo-credits). Box-proven: surfaced a Linode origin behind Cloudflare that passive
crt.sh/DNS alone missed. Remediation if an origin leaks: firewall the origin to CDN ranges only, then
rotate the IP.
