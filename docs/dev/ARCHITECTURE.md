# Nigredo — Architecture and Internals

A living technical reference. The front half reads like a README for someone who
has to work *inside* the code; the back half is a schematic of how the tool
actually works, stage by stage, wire by wire. We update, add to, and correct
this as we review and fix the tool.

Sister documents (do not duplicate them, link to them):
- [`../../README.md`](../../README.md) — user-facing overview, install, quick start, full run order.
- [`DATA_FLOW.md`](DATA_FLOW.md) — the two engines, the firewall, the state-passing artifacts.
- [`COMMANDS_REFERENCE.md`](COMMANDS_REFERENCE.md) — every external command line the tool runs.
- [`MANIFEST.md`](MANIFEST.md) — one-line-per-module manifest.
- [`SETUP.md`](SETUP.md) — venv, sudo, PATH, the tools you supply yourself.

> Status note: this doc was started during the Ponytail review. Sections marked
> **[verified]** were read firsthand from the code this review. Sections marked
> **[from README/DATA_FLOW]** defer to those docs as the authoritative source for
> exact ordering. When we touch a subsystem, update its block here.

---

## Part 1 — Orientation (the readme half)

### What it is

Nigredo is an authorized-pentest recon and scan orchestrator. It wires a large
set of external tools (nmap, subfinder, httpx, ffuf, feroxbuster, nuclei,
nomore403, testssl, katana, gau, trufflehog, gitleaks, dnsx, shuffledns,
dnstwist, dnsrecon, cvemap, and paid APIs) behind one Python package,
`prima_materia`, and collates everything into a single `final_report.xlsx`.

Target platform is Kali/Debian Linux. It runs as the **normal user** (no sudo):
nmap is granted the `cap_net_raw` capability at setup, so raw/SYN scans work
without a root process — nothing can be escalated to root. Runs optionally
inside a `uv` venv (`nigredo-venv`). Sudo stays available as an opt-in fallback.
See [`SETUP.md`](SETUP.md) for the privilege model.

### The one idea that organizes everything: two engines + a firewall

```
         domains.txt                              targets.txt
             │                                         │
             ▼                                         ▼
   ┌───────────────────┐                     ┌───────────────────┐
   │   RECON ENGINE     │                     │    SCAN ENGINE     │
   │ ReconOrchestrator  │                     │     Pipeline       │
   │ (recon_orchestr-   │   discovers hosts   │ (pipeline.py)      │
   │  ator.py)          │ ───────────────────▶│                    │
   │ OSINT, subdomains, │    BUT every host   │ nmap, httpx, ffuf, │
   │ email/breach, repo │    must pass the     │ feroxbuster,       │
   │ secrets, cloud     │    SCOPE FIREWALL    │ nuclei, testssl…   │
   └───────────────────┘    before it is      └───────────────────┘
                             scanned                    │
                                 ▲                       ▼
                                 │                 final_report.xlsx
                          ┌──────────────┐
                          │ SCOPE FIREWALL│  scope.py — ScopeGuard
                          │  scope.txt    │  check() raises ScopeViolation
                          └──────────────┘  on anything not authorized
```

- **Recon engine** (`recon_orchestrator.py`) is driven by `domains.txt`. It finds
  attack surface: subdomains, live hosts, emails, breached creds, exposed repo
  secrets, cloud buckets, typosquats.
- **Scan engine** (`pipeline.py`) is driven by `targets.txt`. It actively scans:
  ports, web content, vulns, TLS.
- **Scope firewall** (`scope.py`, `ScopeGuard`) sits between discovery and action.
  `scope.txt` is the authorization allowlist. Anything the recon engine discovers
  is checked against it before the scan engine is allowed to touch it. This is the
  tool's whole safety premise. **[verified]**

The authoritative end-to-end run order lives in README → "Full run order" and in
[`DATA_FLOW.md`](DATA_FLOW.md). **[from README/DATA_FLOW]**

### Entry points

| Path | Role |
|------|------|
| `run.py` | top-level launcher |
| `nigredo.sh` | shell wrapper (runs as user via uv; no auto-sudo) |
| `prima_materia/__main__.py` | `python -m prima_materia` entry |
| `prima_materia/run_menu.py`, `runmode.py`, `interview.py` | interactive menu, unattended/dry-run mode, the preflight interview that stashes answers |

### Repository shape

- `prima_materia/` — the package (~60 modules). Orchestrators, per-tool wrappers,
  report builder, scope/credit/campaign machinery.
- top-level `*.py` (FunnelWeb.py, js_harvest.py, secret_scan.py, …) — standalone
  helper scanners the package shells out to or imports.
- `tests/` — plain-assert regression tests, no pytest; `tests/run_all.py` is the
  runner (imports each `tests.test_*` module and calls its `test_*` functions).
- `docs/dev/` — these documents.

---

## Part 2 — Technical schematic (the internals half)

### 2.1 Module map by responsibility **[verified — module names]**

```
ORCHESTRATION
  recon_orchestrator.py   recon engine: sequences phase-1/2/final per domain
  pipeline.py             scan engine: sequences the active scan per target
  campaign.py             runs many clients in parallel subprocesses
  runmode.py interview.py run_menu.py runner.py standalone.py   modes & menus

SAFETY / BUDGET
  scope.py                ScopeGuard, ScopeViolation — the firewall
  api_budget.py           CreditLedger, BudgetExceeded — per-tool API caps
  host_validation.py      the in-scope gate for discovered URLs
  resources.py            popen_kwargs(), kill_tree() — child-process hygiene
  interrupt.py            Ctrl+C handling

WEB DISCOVERY / CONTENT
  web_discovery.py        httpx (fingerprint), katana, gau
  ffuf_tool.py            ffuf "brains" discovery pass
  tools.py                feroxbuster + nuclei + testssl + sns + ssh-audit + helpers
  ext_select.py           per-target extension selection  (NEW this review)
  wordlist_select.py      s/m/l raft wordlist chooser
  nomore403_tool.py       403-bypass testing
  iis_recon.py            IIS short-name / tilde probing
  funnelweb.py FunnelWeb.py   Playwright/patchright deep crawler

OSINT / ENUM
  subdomains.py submutate.py   subfinder + shuffledns/dnsx permutation
  emailenum.py snov.py partyon.py   email + breach (SerpAPI/Snov/DeHashed)
  github_enum.py          trufflehog + gitleaks over an org's repos
  cloud_enum.py buckets.py   cloud bucket/blob enumeration (+ GrayHatWarfare)
  dkim.py                 DKIM selector brute (bundled 837-selector list)
  dnstwist_tool.py dnsrecon_tool.py   typosquat + DNS recon
  takeover.py             subdomain takeover checks
  fileenum.py             document metadata harvest (exiftool)
  shodan_tool.py cvemap_tool.py cache.py   infra fingerprint + CVE/PoC enrichment

PARSING / IMPORT
  nmap_parser.py          nmap XML -> structured
  nessus_import.py        Nessus .nessus XML -> findings (defusedxml)
  reconcile.py            directed nmap re-probe of Nessus-reported ports
  classifier.py adjudicator.py validation_map.py   finding triage

REPORT
  report.py               builds final_report.xlsx (openpyxl)
  workbook.py sheetstyle.py scan_summary.py at_a_glance.py   sheet builders & styling
  partyon.py burp_export.py   extra report inputs/exports
  metrics.py campaign_dashboard.py   progress state the dashboard reads
```

### 2.2 The "wires": artifacts passed between stages **[verified for the web path]**

Stages do not call each other directly; they hand off through files in `outdir`.
The important ones for the web-content path:

```
web_urls (pool)
   │
   ▼  web_discovery.run_httpx   (-tech-detect -web-server -json)
httpx_output.jsonl ─────────────────────────────────────────────┐
   │  parse_httpx() -> {url,status,title,webserver,tech,cdn}      │
   ▼                                                              │
ffuf_tool.run_ffuf   (calibrated discovery, keeps 403s)          │ read by
   │  writes ffuf_<host>_<port>_<label>.json per target          │ ext_select
   ▼  collapses hits to 1-dir-deep, dedupes                       │ .build_index()
ffuf_hits.txt  ──────────────────────────────────────────────▶   │ for per-target
   │  (feroxbuster recursion seeds)                               │ extensions
   ▼                                                              │
tools.run_feroxbuster  (recursive content discovery) ◀───────────┘
   │  writes feroxbuster_<host>_<port>_<label>.json per target
   ▼
report.py globs feroxbuster_*.json / ffuf_*.json -> findings sheets
```

Division of labor (a core design decision, do not "simplify" it away):
**ffuf is the brains** — one calibrated directories pass that maps which doors
exist and keeps 403s as leads; **feroxbuster is the workhorse** — it recurses
down only the 1-dir-deep seeds ffuf confirmed, so it never re-walks the whole
site. Both run **per host** (not one batch) so one bad target cannot sink the run
and each writes its own JSON. **[verified]**

Other key wires: `targets.txt`/`scope.txt` (authorization), `*_output` files per
OSINT tool, Nessus XML in → `reconcile.py` directed re-probe → union-merge into
the scan results (this merge is scope-checked per IP).
See [`DATA_FLOW.md`](DATA_FLOW.md) §4 for the full artifact list. **[from README/DATA_FLOW]**

### 2.3 Content-discovery subsystem (where flooding is controlled) **[verified]**

This is the subsystem most able to over-query a client, so it has the most
guards. Five levers keep request volume down and on-target:

1. **Wordlist SIZE** — `wordlist_select.py`. Chooses the SecLists `raft`
   small/medium/large list for the requested type (directories/words/files).
   Default medium; large is flagged inline as EXTREME. Size is chosen once at the
   preflight interview and stashed so unattended runs honor it. Resolves the real
   SecLists base dynamically rather than assuming `/usr/share/seclists`.

2. **Extensions (per target)** — `ext_select.py` *(NEW this review)*. Reads each
   host's `webserver`+`tech` from `httpx_output.jsonl` and hands that host only
   its stack's extensions, instead of one global `php,html,txt,asp,aspx,jsp,json`
   list fired at everyone. Each extension is a full extra sweep of the wordlist,
   so trimming to the real stack is the single biggest reduction in wasted
   requests.

   Safety rule — **never under-cover**: it trims *only* when it positively
   recognizes a platform/language for that exact host. An unfingerprinted host, or
   one with ambiguous signals (two stacks at once), falls back to the configured
   list, i.e. exactly the old behavior. The fingerprint always exists by the time
   content discovery runs, because httpx runs earlier in the same web phase of the
   scan engine. Current stack table:

   | Stack signal (in webserver/tech) | Extensions handed to the host |
   |----------------------------------|-------------------------------|
   | microsoft-iis, iis/, asp.net, aspnet, x-aspnet | asp, aspx, ashx, asmx, config |
   | coldfusion, cfml, lucee | cfm, cfc |
   | tomcat, jboss, wildfly, jetty, glassfish, weblogic, websphere, spring, servlet, jsf, struts, grails | jsp, jspx, do, action |
   | php, wordpress, drupal, joomla, laravel, symfony, codeigniter, magento, typo3, prestashop, moodle | php, phtml, php5, inc |
   | (plus `html, txt` on every matched stack) | |
   | nothing matched / two matched / host not fingerprinted | **fall back to configured list** |

   Deliberately conservative: a bare `nginx`/`Apache` with no language signal is
   NOT trimmed, because the webserver alone does not reveal the backend. A more
   aggressive mode can be layered on later.

3. **Rate / health** — feroxbuster uses `--rate-limit` with an adaptive mode
   (`feroxbuster_rate_mode`, default `auto_tune_capped`); ffuf runs a live meter
   that watches error ratio and req/sec and skips a target for manual re-test when
   it is rate-limited or stalled, rather than grinding or bailing the whole scan.

4. **Wordlist (per target)** — `ext_select.py` *(NEW this review)*. The other
   half of trimming. On a POSITIVELY identified product, the generic raft list is
   replaced by the SecLists list made for that stack ("targeted replaces
   generic"); unknown/ambiguous hosts keep raft-medium, so nothing is
   under-covered. Product detection is ordered and specific-first (a
   WordPress-on-Apache host resolves to `wordpress`, not `apache`). Wordlist names
   are the CURRENT SecLists paths (SecLists 2025.1 moved them into subfolders),
   resolved against the actual install with the old flat name and `joomla*`/
   `moodle*` globs as fallbacks, and raft as the final fallback when a list is not
   on disk — exactly the operator's page's advice to "confirm paths against the
   installed tree." Verified mapping (relative to `Discovery/Web-Content/`):

   | Product | List (current path) | Falls back to |
   |---------|--------------------|---------------|
   | IIS / .NET | `Web-Servers/IIS.txt` | old `IIS.fuzz.txt`, then raft |
   | Apache | `Web-Servers/Apache.txt` | `Apache.fuzz.txt`, then raft |
   | Tomcat | `Web-Servers/Apache-Tomcat.txt` | `tomcat.txt`, then raft |
   | Spring/Java | `Programming-Language-Specific/Java-Spring-Boot.txt` | `spring-boot.txt`, raft |
   | WordPress | `CMS/wordpress.fuzz.txt` | raft |
   | Drupal | `CMS/Drupal.txt` | raft |
   | Joomla | `CMS/joomla-plugins.fuzz.txt` (`CMS/joomla*`) | raft |
   | SharePoint | `CMS/Sharepoint.txt` | raft |
   | Jenkins | `Service-Specific/Jenkins-Hudson.txt` | raft |
   | PHP / Node / Django / Flask / Laravel / Rails / nginx / unknown | (no dedicated list) | **raft-medium** |

   **Assetnote** lists are installed by `setup.sh` (newest-per-stack, pulled from
   the CDN manifest) but kept as an opt-in heavier second pass, not the default:
   they are multi-MB (`httparchive_directories_1m` is ~20 MB), the opposite of
   the lean, anti-flood goal. Use them via the tools' "custom wordlist" path.

5. **High-value path bundle (per target)** — `ext_select.py` *(NEW this review)*.
   On a detected stack, a tiny inline list of that stack's crown-jewel paths (from
   the operator's Part-13 fingerprint table — e.g. IIS → `web.config.bak`,
   `trace.axd`, `elmah.axd`; Spring → `actuator/env`, `actuator/heapdump`;
   WordPress → `wp-config.php.bak`, `wp-json/wp/v2/users`) is written to
   `highvalue_<stack>.txt` and run as a first, ~5-10-request pass. Near-guaranteed
   signal at negligible cost. Bundled inline (not from SecLists) so it is
   self-contained and tamper-proof. The filenames the operator's page used were
   out of date vs current SecLists; the current SecLists names are used here.

Levers 1-5 are wired per target in `ffuf_tool.run_ffuf` and
`tools.run_feroxbuster` (feroxbuster's pass loop was inverted to target-outer so
the wordlist can vary per host). Tests: `tests/test_ext_select.py`.

**Targeting audit trail.** Every host's choice is both printed to the terminal
and appended to one consolidated `targeting.log` at the engagement root
(`audit.record_targeting` / `record_outcome`): a `PLAN` line per host (tool,
host, wordlist(s), extensions, high-value y/n) and a `DONE` line with the outcome
(hits / skipped-dead / rate-limited / passes-that-produced-output). An operator
who steps away can read `targeting.log` afterward to see exactly which lists each
host got and what succeeded. Always on; `--dry-run` records the PLAN lines (the
full plan) without the DONE outcomes.

### 2.4 Scope firewall internals **[verified]**

`scope.py` → `ScopeGuard`:
- `from_file(scope.txt)` loads rules; an empty/comment-only file **raises** (fails
  closed — never "allow everything").
- `check(target)` raises `ScopeViolation` unless the target matches a rule.
  Hostnames are exact + case-insensitive; `*.client.com` matches children but NOT
  the apex and NOT siblings (`evilclient.com`); IPs are tested for CIDR membership.
- `scannable_targets(max_hosts=…)` trips its broad-range guard *before*
  materializing the host list, so a `/8` in `scope.txt` cannot OOM the box.

Locked in by `tests/test_scope.py`. Every place that turns discovered data into
an action (URL gating in `host_validation.py`, the Nessus union-merge in
`pipeline.py`, reconcile re-probes) must pass through `check()`. The review has
closed several bypasses here.

### 2.5 API credit ledger **[verified]**

`api_budget.py` → `CreditLedger` meters spend against paid APIs (SerpAPI, Snov.io,
DeHashed, GrayHatWarfare, Shodan, cvemap/PDCP) with per-tool caps; over-cap raises
`BudgetExceeded`. In campaign mode the ledger is shared across all client
subprocesses through a lock-guarded file named by `NIGREDO_SHARED_LEDGER`, so N
parallel clients honor ONE global cap instead of N separate ones.
Tools that call a paid API record their spend through the ledger — e.g.
`emailenum.py` records SerpAPI searches.

### 2.6 CVE/PoC enrichment and rate-limit politeness **[verified]**

`cvemap_tool.py` collects the discovered tech list (httpx tech-detect + shodan
CPEs + FunnelWeb signals) and maps it to CVEs. `cache.py` then looks up public
PoCs per CVE/tech. The PoC lookup runs a small worker pool with a *shared adaptive
rate limiter*: on an HTTP 429/403 "too fast" it backs all workers off (honoring
`Retry-After`) and grows its base delay, cooling down before the upstream blocks
us, rather than silently treating a 429 as "no results".

### 2.7 Campaign concurrency model **[verified]**

`campaign.py` launches one subprocess per client (default `--max-parallel 3`),
all sharing one filesystem results root and the one shared credit ledger. Hygiene
the review added/confirmed:
- a per-client **PID lockfile** refuses a second live launch for the same client
  and reclaims a stale (dead-PID) lock, so a client is never double-scanned;
- children are spawned with `resources.popen_kwargs()` and torn down with
  `resources.kill_tree()` on Ctrl+C, and per-client log file handles are closed on
  reap/interrupt (no fd leak);
- per-client config dumps are written with secrets redacted when the matching env
  var is set.

### 2.8 Report assembly **[verified — module]**

`report.py` builds `final_report.xlsx` with openpyxl, one sheet per finding class,
globbing the per-tool JSON/CSV artifacts out of `outdir`. Cell values are scrubbed
of control characters and spreadsheet-formula injection prefixes (`= + - @`) before
writing, and each sheet is wrapped so one bad input sheet can
never abort the whole workbook. Styling/layout live in
`sheetstyle.py`, `workbook.py`, `scan_summary.py`, `at_a_glance.py`. See
[`DATA_FLOW.md`](DATA_FLOW.md) §5. **[from README/DATA_FLOW]**

### 2.9 Standalone scanners (FunnelWeb's helpers) **[verified]**

These seven top-level modules are **pure libraries** (no CLI / `__main__`). The
chain is: `prima_materia` runs the bundled crawler `FunnelWeb.py` as a
**subprocess** (`funnelweb.py` pushes the script dir onto `PYTHONPATH` so the bare
imports resolve), and `FunnelWeb.py` imports these to analyze what it crawled.

| Module | Does | Wraps | In → Out |
|--------|------|-------|----------|
| `js_harvest.py` | find `<script src>`, fetch each JS once (dedupe by URL then content hash), keep provenance | pure-python (`aiohttp`/`aiofiles`) | crawled HTML → `<out>/js/` + `js_manifest.csv` |
| `php_harvest.py` | find `.php`, detect source disclosure (`<?php`), hunt backup/leftover source | pure-python | HTML/links → `<domain>/php/`, `php/source/` (semgrep's input) |
| `jsluice_scan.py` | extract endpoints + secrets from JS via AST | **`jsluice`** (Go) subprocess | local `.js` paths → ranked `JSUrl` rows / raw secrets file |
| `retirejs_scan.py` | find known-vulnerable JS libs (version → CVE/GHSA) | **`retire`** (npm) subprocess | `<out>/js/` dir → `retire` JSON → findings |
| `secret_scan.py` | regex secret detection (entropy + allowlist + tiers) | pure-python (opt. `jsbeautifier`) | JS text/file/folder → `SecretFinding` rows (unmasked, internal) |
| `semgrep_scan.py` | static analysis of leaked PHP source | **`semgrep`** subprocess (`p/php`, `p/security-audit`) | `php/source/` dir → semgrep JSON → findings |
| `login_detect.py` | flag login/auth portals from fetched HTML | pure-python | HTML+URL → `LoginFinding` rows (no extra requests) |

**Fixes applied to these this review:**
- `secret_scan` now recurses and includes `.mjs` (it missed harvested `.mjs`/
  nested JS, so some JS was never secret-scanned).
- `retirejs_scan` deletes any stale output file before running, so a failed run
  can't have last run's results parsed as current (retire exits 13 on vulns, so
  the return code can't be the guard).
- `php_harvest` now also probes the extension-replaced backup `page.bak` (only the
  suffix-appended `page.php.bak` was being requested; the two variant entries
  collided and one was deduped away).
- `jsluice_scan` batches file paths across invocations (400/batch), so a huge
  harvest can't exceed the OS command-line length limit and lose every result.
- `login_detect` docstring corrected to match the intentional strict gate
  (password AND username required; SSO-only and password-only pages are
  deliberately not flagged — an operator anti-false-positive policy).

**Left as-is (noted, not changed):** `js_harvest.fetch_all` fetches JS
sequentially despite being async — kept deliberately polite (parallelizing would
raise request rate against the target, against the tool's anti-flood ethos);
`semgrep_scan` runs with `--timeout 0` (no per-rule limit), bounded only by the
outer 900 s — acceptable because only the small confirmed-leaked-source set is
scanned.

---

## Part 3 — Review status tracker

One row per subsystem, updated as we touch it.

| Subsystem | State | Notes |
|-----------|-------|-------|
| Scope firewall | hardened | Nessus-merge + URL-gate bypasses closed; tests in place |
| Report builder | hardened | formula-injection scrub + per-sheet isolation |
| Credit ledger | hardened | shared cross-process cap; SerpAPI spend recorded |
| Campaign | hardened | PID lock, kill_tree/fd/redaction fixes |
| CVE/PoC cache | hardened | adaptive rate-limit backoff; 429 no longer read as "no PoCs" |
| Content discovery — extensions | **new** | per-target `ext_select.py`; conservative, never under-covers |
| Content discovery — wordlists | **new** | per-target stack list replaces raft; verified SecLists names; raft fallback |
| Content discovery — high-value bundle | **new** | inline Part-13 crown-jewel paths per stack; first cheap pass |
| Assetnote lists | **new** | installed by `setup.sh` (manifest-driven); opt-in heavy second pass |
| Privilege model (PATH/sudo/setcap) | **done** | RESOLVED (Option A): run as user, nmap gets cap_net_raw, no auto-sudo, capability preflight |
| Report restyle performance | **done** | large sheets use CF zebra + column font instead of per-cell loop |
| FunnelWeb scanners | **reviewed** | secret_scan/retirejs/php_harvest/jsluice fixes; login_detect docstring; §2.9 |

---

## Not yet documented here

Exact cross-engine phase ordering (recon phase 1/2/final vs scan phase-0 web/
phase-1 Nessus) is intentionally deferred to README "Full run order" and
`DATA_FLOW.md` so there is one source of truth for sequence. The bundled crawler
`FunnelWeb.py` itself (crawl loop, frontier, stealth) is summarized only as the
parent of the §2.9 scanners; profile it here if we review it in depth.
