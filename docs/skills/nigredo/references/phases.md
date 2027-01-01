# nigredo — architecture, run order, and tool inventory

## Two engines + a scope firewall

nigredo has two independent engines with a hard boundary between them:

| | Recon engine | Scan engine |
|---|---|---|
| Class | `ReconOrchestrator` (`prima_materia/recon_orchestrator.py`) | `Pipeline` (`prima_materia/pipeline.py`) |
| Driven by | **`domains.txt`** — the client's apex domains | **`targets.txt`** — the authorized IPs/CIDRs/hosts |
| Does | passive/OSINT enumeration, crawling, breach lookups | port scan, web probing, fuzzing, vuln checks, TLS/SSH |
| Touches the target actively? | No (discovery only) | Yes |

**The firewall:** recon domains are recon input *only*. They are never resolved to an IP and handed
to the scan side — the scan engine is built with `correlate_domains=[]`, so a recon domain never
becomes a scanned host on its own. The division is by **source** (recon domains vs. `targets.txt`),
not by IP-vs-hostname: a hostname you deliberately put in `targets.txt` **is** scanned. Every active
target is additionally checked against `scope.txt` (`ScopeGuard` in `scope.py`) before nmap runs; an
out-of-scope target halts the run with a `ScopeViolation`.

## How state flows

Stages hand off through on-disk artifacts (the "wires"): `targets.txt`, `domains.txt`,
`urls.txt`/`403.txt` (the web pool), `results.json` (nmap/probe), per-tool `*.json/.jsonl/.csv`,
and `state.json` / `recon_state.json` / `phase0_state.json` (resume + live dashboard).
`report.build_report` reads them all and assembles the workbook.

## Full run order

### Phase 0 — scan engine (`Pipeline.run`)
WebGet (httpx → `urls.txt`/`403.txt`) → nmap **SYN sweep** → Nessus union-merge (if a `.nessus` is
provided) → optional stacked ACK/FIN/NULL/Xmas (off by default) → **Shodan** passive enrich → nmap
**deep** per host → **classify** ports (web/tls/auth/other) → **probe** web endpoints →
`emit_target_files` (sets the web pool to `urls.txt`, or prints a loud `[STOP]` if empty) →
honeypot/Nessus reconcile → Burp live-URL list → TLS-verify → **httpx** (fingerprint) → **katana**
(crawl) → **gau** (recon domains only) → build URL pool → **nuclei** pass 1 (takeover-only) →
**nuclei** pass 2 (full, over `urls.txt`) → **ffuf** → **feroxbuster** → **nomore403** → **testssl**
→ **sns** (IIS) → **ssh-audit** → write `scan_summary.xlsx`.

Every web/service tool is wrapped in an isolation helper: if one tool crashes, the rest of the phase
still runs.

### Phase 1 — recon engine, per domain
dnsrecon → dnstwist → dkim → subdomains → takeover → submutate → fqdn_resolve → fileenum → buckets →
cloud_enum → trufflehog → gitleaks → **FunnelWeb** (crawler, runs last).

### Phase 2 — recon engine, per domain
**LinkThief** (email enum) → **PartyOn** (DeHashed breach/credential lookup) → **SnovFall** (Snov.io emails).

### Final stage — once, after all domains
Shodan on-demand collect → **cvemap** (CVEs from discovered tech) → PoC cache lookup →
`build_report` → `final_report.xlsx` + a `.campaign_complete` marker.

> The interactive `start` path runs a **discovery pre-pass** (subfinder + WebGet) *before* phase 0,
> so the recon engine then skips re-enumerating subdomains. The campaign child path has no pre-pass,
> so it runs the full subdomain enumeration inside the recon engine instead.

## The web pool (single-pool design)

The web fuzzers run off **one** list, authored by WebGet (`host_validation.py`):

1. WebGet correlates `targets.txt` (IP spine, CIDRs expanded) with discovered subdomain names,
   applies an in-scope re-resolution gate, and lets **httpx** decide liveness. A host gets a line in
   **`urls.txt`** only for the scheme(s) httpx confirmed live; 403 responders also go to **`403.txt`**.
2. `Pipeline` picks up `urls.txt` as the single web pool. **ffuf**, **feroxbuster**, and the full
   **nuclei** pass all read it. **nomore403** reads the 403 set (`403.txt` ∪ the 403s ffuf/ferox found).
3. **There is no fallback.** If `urls.txt` is empty, a loud `[STOP]` banner explains why and the web
   tools skip cleanly. One pool, one source of truth — so an empty web section almost always means
   WebGet found nothing live, not that a tool silently failed.

## Tool inventory

### Recon engine — Phase 1
| Tool | Purpose |
|---|---|
| dnsrecon | DNS records + AXFR zone-transfer attempts |
| dnstwist | registered lookalike / typosquat domains (+ WHOIS/NS backfill) |
| dkim | DKIM selector brute-force over a bundled 837-selector list |
| subdomains | passive + resolved subdomain enum (subfinder → shuffledns → dnsx) |
| takeover | subdomain-takeover checks (nuclei `-tags takeover`) |
| submutate | learns the target's naming vocabulary, mutates, re-resolves + validates |
| fqdn_resolve | 2-of-3 (dnsx/Nessus/dig) confirmed FQDN↔IP scope tiers |
| fileenum | SerpAPI filetype/dork document discovery + metadata & secret extraction |
| buckets | GrayHatWarfare cloud bucket/blob enumeration (offset-paged by subscription tier) |
| cloud_enum | active AWS/Azure/GCP bucket brute-force |
| trufflehog | GitHub org secret scanning with live verification |
| gitleaks | clones the org's public repos and scans their history |
| FunnelWeb | headless crawler (patchright) → JS/PHP harvest → jsluice/retire.js/semgrep/secrets/login-detect + cloud-bucket detection |

### Recon engine — Phase 2
| Tool | Purpose |
|---|---|
| LinkThief (`emailenum`) | LinkedIn employee → email enumeration via SerpAPI |
| PartyOn (`partyon`) | DeHashed breach/credential lookup via the external `PartyOn.py` (optional Entra spray) |
| SnovFall (`snov`) | Snov.io domain email search |

### Recon engine — Final stage
| Tool | Purpose |
|---|---|
| cvemap | maps discovered technology/versions to CVEs |
| cache | looks up public PoCs for those CVEs (records URLs only) |

### Scan engine — Phase 0
| Tool | Purpose |
|---|---|
| nmap | SYN sweep, service/deep `-sV -sC`, optional ACK/UDP/stealth |
| classifier | tags open ports as web / tls / auth_surface / other |
| probe | confirms scheme with curl (records redirects, no cross-host follow) + TLS handshake |
| shodan | passive InternetDB (free) + optional host-lookup / on-demand scan |
| httpx | web liveness + fingerprinting |
| katana | web crawl |
| gau | archived URL discovery (recon domains only) |
| nuclei | template vuln scanning (full pass over `urls.txt`; separate takeover pass) |
| ffuf | calibrated directory/content discovery with a liveness gate |
| feroxbuster | recursive content discovery (one process per host) |
| nomore403 | 403/401-bypass testing (safe mode strips state-changing verbs) |
| testssl | TLS/SSL audit per endpoint (flat `--csvfile` output, read in preference to JSON) |
| sns | IIS 8.3 short-name discovery + IIS recon enrichment |
| ssh-audit | SSH configuration/algorithm audit |
| Nessus import | parses a `.nessus` export and reconciles it against nmap |

Configuration: two schemas in one file — `Config` (`config.py`, phase-0 scan settings) and
`ReconConfig` (`recon_config.py`, phase-1/2 settings). A single `recon_config.json` is loaded by
both; each tolerates the other's keys. For a module-by-module map see the repo's
`docs/dev/MANIFEST.md`.
