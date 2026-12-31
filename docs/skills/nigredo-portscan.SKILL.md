---
name: nigredo-portscan
description: >-
  Nigredo phase-0 host discovery/port scan: the scope guard, WebGet host-validation, the nmap
  sweep/deep + service classification. Use when running or debugging the active scan's first stage,
  or when it stalls at nmap.
---
# Nigredo portscan (phase-0 entry)
Order: **scope guard** validates every `targets.txt` host against the allowlist (`[scope] N validated`)
→ **host_validation / WebGet** correlates targets + any subfinder output into `urls.txt` (the in-scope
web pool) → **nmap sweep** (`--privileged -sS -Pn -sV -sC --top-ports 1000 -T3 …`, hardcoded `-sS` at
`fornax.py:124`; the DEEP pass honors `deep_scan_type`, default `-sT`) → **classify** services into
web / tls / auth_surface / other → **Shodan InternetDB** enrich → emit per-class target files under
`results/<eng>/targets/`.

Those classified files feed everything downstream — if the web pool is empty, all web stages skip
("web pool is empty"), and if no auth_surface is classified, nuclei_network has nothing.

**Gotchas:** needs `cap_net_raw` (or root) for `-sS` — preflight prints "nmap has cap_net_raw, raw
scans run as non-root." Over a **VPN / raw-restricted network the `-sS` sweep stalls** (hang at
"Starting Nmap"; `--host-timeout` 90m) while normal TCP/HTTPS works — use `-sT` or go passive-only
(see nigredo-pacing / nigredo-scope-safety).
