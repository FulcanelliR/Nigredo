---
name: nigredo-subdomains
description: >-
  Nigredo passive subdomain discovery + resolution + takeover: subfinder, fqdn_resolve (dnsx),
  submutate (permutation), takeover (nuclei). Use when running/validating the subdomain stages or
  the resolved-host list that seeds active scope.
---
# Nigredo subdomains
- **subdomains** — `subfinder` passive enumeration over the recon domains (API-key sources + a
  SecurityTrails slot = ~1 ST credit/domain when wired). Passive OSINT, no traffic to the target.
- **fqdn_resolve** — `dnsx` resolves the discovered FQDNs to live A/AAAA/CNAME (filters dead names).
- **submutate** — permutation/alteration (gotator/altdns-style) + re-resolve to find unlisted hosts.
- **takeover** — `nuclei` subdomain-takeover templates against dangling CNAMEs.
The resolved live subdomains feed host_validation / the web pool; they are NOT auto-promoted into the
active `targets.txt` scope — a human adds in-scope owned hosts there (see nigredo-scope-safety).
