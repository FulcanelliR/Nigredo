# nigredo
<p align="center">
  <img src="Soleil_Noir.gif" alt="Soleil Noir" width="400" />
</p>

**A two-engine reconnaissance and active-scan orchestrator for authorized penetration testing.**

`nigredo` (Python package `prima_materia`) drives an entire external engagement from a single
command: passive OSINT/recon across a client's domains, an authorized active scan of the
in-scope hosts, and a consolidated Excel deliverable at the end. It wires ~30 industry tools
(nmap, subfinder, httpx, nuclei, ffuf, feroxbuster, nomore403, testssl, katana, gau,
trufflehog, gitleaks, DeHashed, Snov.io, and more) into one resumable, scope-aware pipeline
and folds every result into one workbook.

> **Authorized use only.** nigredo performs active scanning (nmap SYN scans, directory
> fuzzing, template-based vuln checks) and breach/credential lookups, and can optionally
> password-spray. Run it **only** against systems you have explicit written authorization to
> test. You are responsible for staying within your rules of engagement.

---

## How to read this manual

This document is written as a layered machine manual: a **User Manual** on top, a **Technical
Reference** below. You choose how deep to go by how far you read. Nothing below the line you stop
at is needed to use everything above it.

| If you want to… | Read | You can stop after |
|---|---|---|
| Get it running once, fast | §3 Install → §4 Quick start | §4 |
| Operate real engagements | Part I (§1–§10) | §10 |
| Understand how it works | add Part II §11–§14 | §14 |
| Audit or modify the code | all of Part II (§11–§20) | §20 |

**Part I, User Manual (§1–§10):** operate the tool. No code knowledge assumed.
**Part II, Technical Reference (§11–§20):** how it is built, for reading, auditing, or changing
the code.

### Contents

**Part I, User Manual**
1. [What nigredo does](#1-what-nigredo-does)
2. [Before you run it](#2-before-you-run-it)
3. [Install](#3-install)
4. [Quick start](#4-quick-start)
5. [Everyday operation (commands & flags)](#5-everyday-operation-commands--flags)
6. [The input files you control](#6-the-input-files-you-control)
7. [Running many clients (campaign mode)](#7-running-many-clients-campaign-mode)
8. [Reading the report](#8-reading-the-report)
9. [API keys](#9-api-keys)
10. [If a run stops or looks wrong](#10-if-a-run-stops-or-looks-wrong)

**Part II, Technical Reference**
11. [Architecture: two engines + a scope firewall](#11-architecture-two-engines--a-scope-firewall)
12. [How the data flows](#12-how-the-data-flows)
13. [Full run order](#13-full-run-order)
14. [The web pool (single-pool design)](#14-the-web-pool-single-pool-design)
15. [Tool inventory](#15-tool-inventory)
16. [Configuration schemas](#16-configuration-schemas)
17. [The report pipeline](#17-the-report-pipeline)
18. [The privilege model](#18-the-privilege-model)
19. [Repository layout](#19-repository-layout)
20. [Development docs](#20-development-docs)

[About the name](#about-the-name) · [License](#license)

---
---

# Part I, User Manual

*Everything in this part is operation only; no code knowledge is assumed.*

---

## 1. What nigredo does

Give it a client's **domains** (for recon) and the authorized **targets** (for scanning), and
it will:

- **Enumerate the attack surface**: subdomains (subfinder → shuffledns → dnsx), DNS records
  and zone transfers, typosquat/lookalike domains, DKIM selectors, mail-provider and email-spoofability grading
  (SPF/DMARC/MX), and exposed files/documents.
- **Harvest OSINT & credentials**: employee emails (LinkedIn via SerpAPI, Snov.io), breach
  data and credential pairs (DeHashed), GitHub org secrets (trufflehog + gitleaks), and public
  cloud buckets (GrayHatWarfare + cloud_enum).
- **Crawl web apps**: a headless (patchright/Playwright) crawler that harvests JS/PHP and runs
  jsluice, retire.js, semgrep, secret/login-portal detection, and cloud-bucket detection over what it finds.
- **Actively scan the in-scope hosts**: nmap (SYN sweep + service/deep scans), web liveness
  probing, content discovery (ffuf, feroxbuster), template vuln scanning (nuclei), 403-bypass
  testing (nomore403), TLS auditing (testssl), IIS short-name discovery (sns), and ssh-audit.
- **Enrich & correlate**: Shodan/InternetDB, CVE mapping from discovered technology (cvemap),
  public PoC lookups, and full ingestion of a Nessus `.nessus` export (reconciled against nmap).
- **Produce one deliverable**: a multi-tab `final_report.xlsx` with a clickable cover page, a
  **Metadata** sheet, the **External Attack Surface** host-by-host breakdown, a CVSS-ranked
  findings page, credential-testing result tables, a Burp target list, and a tab per data source,
  with the raw logs embedded inside the workbook file as a travelling backup.

It is **resumable** (every tool writes a completion marker; re-running continues where it left
off) and **scope-safe** (an authorization allowlist gates every active target before a single
packet is sent).

---

## 2. Before you run it

- **Authorization.** This tool sends real packets at targets and looks up real breach data. Only
  run it against systems you are contracted and authorized in writing to test, and stay inside
  your rules of engagement. The scope allowlist (§6) is a safety net, not a substitute for that
  authorization.
- **Platform.** Target platform is **Kali/Debian-family Linux**. No root is needed, the
  installer grants nmap one capability instead (see §3, and §18 for why).
- **Network.** Many steps reach the internet (passive data sources, paid APIs, the target).
  Expect a full engagement to run for a while and to use any API credits you have configured.

---

## 3. Install

```bash
./setup.sh            # create the uv venv, install Python deps, offer to install each tool
chmod +x nigredo.sh   # once, after unzipping (zip drops the +x bit)
```

`setup.sh`:

1. Creates a `uv` virtualenv named `nigredo-venv` (falls back to `python -m venv`).
2. Installs the Python dependencies from `requirements.txt` and verifies the critical ones
   actually import (aiohttp/aiofiles/patchright/dns).
3. Installs the **Patchright** browser (undetected Chromium, plus Chrome for `--stealth`) and
   `xvfb` (for an invisible `--stealth` display).
4. Checks every external tool and, for each missing one, **offers to run its install command**
   (`[Y/n]` per tool). Flags: `--yes`/`-y` auto-accepts; `--check-only` reports without installing.
5. Sets up the script tools: **FunnelWeb.py** (ships in the package), **PartyOn** (git-cloned
   from GitHub, dropped at the tool root, and patched to read the DeHashed key from the
   environment), and **RAM** (git-cloned and `go build`-ed to `~/.local/bin/ram`). **cloud_enum**
   is offered as a `uv tool install` from its GitHub repo (it is not on PyPI, the package name
   there is a quarantined placeholder, and not in apt outside Kali).
6. Offers to grant nmap the `cap_net_raw` capability so the whole pipeline runs as your normal
   user (see §18 for the full rationale and the exact grant).

**External tools by category:**

- **Go:** subfinder, shuffledns, dnsx, nuclei, ffuf, trufflehog, sns, jsluice
- **apt:** feroxbuster, gitleaks, nmap, dnsrecon, dnstwist, dig (dnsutils), git, ssh-audit, exiftool
- **npm:** retire (retire.js) · **pip:** semgrep, jsbeautifier
- **Special:** testssl.sh (git clone + symlink), FunnelWeb.py (bundled), PartyOn.py (auto-cloned), RAM (git clone + go build)

> **No sudo needed to run.** nmap's raw scans need raw sockets; rather than run everything as
> root, `setup.sh` grants **only nmap** the `cap_net_raw` capability. A run-time preflight
> **hard-stops** the run (printing the exact `setcap` command) if that capability is missing, so
> you fix it up front rather than failing mid-scan. Re-apply the grant after every nmap upgrade.
> Full details in [§18](#18-the-privilege-model).

---

## 4. Quick start

A single engagement, end to end:

```bash
./nigredo.sh init      # scaffold the engagement input files
#   -> edit targets.txt  (REQUIRED: the IPs/CIDRs/hosts you're authorized to scan)
#   -> edit scope.txt    (your authorization allowlist)
./nigredo.sh start      # pick "Everything" from the menu, enter the recon domain(s), walk away
```

Without the launcher wrapper (it just runs the command through `uv` as your user):

```bash
python run.py engagement-init      # scaffold config.json, recon_config.json, targets.txt, ...
#   edit targets.txt
python run.py engagement           # run
```

`targets.txt` is a **hard requirement**: nigredo will not start a run with an empty
`targets.txt` (no more accidental recon-only runs that burn a day and API credits). CIDRs in
`targets.txt` are expanded to individual IPs automatically where a tool needs it.

When the run finishes, open `results/<engagement>/final_report.xlsx`, it opens on a **Contents**
cover page (§8).

---

## 5. Everyday operation (commands & flags)

All are subcommands of `python -m prima_materia` (the `nigredo.sh` verbs in parentheses):

| Command | Purpose |
|---|---|
| `engagement-init` (`init`) | Scaffold **all** input files. Preserves existing configs; refreshes an unfilled `targets.txt`. |
| `engagement` (`start`) | The main run. Shows a menu, gathers domains + a setup interview up front, then runs unattended. |
| `recon -c cfg [--with-scan]` | Run the recon engine. `--with-scan` runs phase 0 first, this is the campaign child command. |
| `run -c cfg` | Active-scan `Pipeline` only. |
| `recon-init` | Scaffold `recon_config.json` + `domains.txt`. |
| `campaign {init,configure,run,status}` | Multi-client orchestration (see §7). |
| `report -c cfg [-o out]` | Rebuild `final_report.xlsx` from what's already on disk. |
| `install-missing` (`tools`) | Interactive external-tool installer. |
| `prima_materia.adjudicator --folder P [--audit-only]` | Score a finished run and rebuild the workbook; emits a CLEAN/UNFINISHED verdict (§10). |

Useful flags on the run commands: `--dry-run` (print the commands, run nothing), `--yes`
(accept prompts), `--no-prompt` (fully unattended), `--manual` (single-tool mode).

---

## 6. The input files you control

Three plain-text files in the engagement folder are the whole operator contract:

| File | Role |
|---|---|
| `targets.txt` | the active-scan scope, IPs, CIDRs, hostnames. **Required.** CIDRs auto-expanded. |
| `scope.txt` | the authorization allowlist (CIDR/IP/host/`*.wild`); every active target is checked against it |
| `domains.txt` | the recon apex domains (recon input only, never scanned on their own; see §11) |

The `targets.txt` requirement is enforced at every entry point, the interactive run, the campaign
child, and the campaign launcher all refuse to proceed with an empty one, and the scan engine
itself hard-stops if no in-scope targets remain. An active target that is not covered by
`scope.txt` halts the run with a `ScopeViolation` before any packet is sent.

---

## 7. Running many clients (campaign mode)

For running several clients in one sitting:

```bash
./nigredo.sh campaign-init        # make results/<client>/ folders (targets.txt, domains.txt, per-client recon_config.json)
./nigredo.sh campaign-configure   # run the setup interview per client (--mode same | each)
./nigredo.sh campaign-run         # launch them (one subprocess per client, --max-parallel N, default 3)
./nigredo.sh campaign-status      # where each client stands
```

(The launcher verbs are hyphenated. The equivalent raw form is
`python -m prima_materia campaign {init,configure,run,status}`.)

Each client gets its own folder and `recon_config.json`. `campaign run` classifies clients
(ready / no-recon-domains / **no-targets** / completed / partial), **refuses** any client with an
empty `targets.txt`, and won't re-run a completed client without `--force`.

A live TUI **dashboard** shows a per-client progress bar (done/total stages), the current stage,
and elapsed time, a phase-0 bar while scanning, then the recon bar. Press `q` to detach the view;
the run keeps going. `--no-dashboard` prints plain per-client completion lines instead.

---

## 8. Reading the report

Two workbooks land in `results/<engagement>/`:

- **`scan_summary.xlsx`**: a triage worktop written by the scan engine (phase 0).
- **`final_report.xlsx`**: the consolidated deliverable, built by `report.build_report`. It is
  written under a guaranteed-save wrapper (one failing sheet can't sink the file), and the raw
  log/data files are **embedded inside the `.xlsx` archive** as a travelling backup (extract with
  any unzip tool).

**The cover page.** `final_report.xlsx` opens on a **Contents** sheet: an engagement banner
(client + scan date), headline counts (targets, findings, harvested emails, spray list, cloud
files, subdomains), a severity colour legend, and a clickable index of every tab. Each tab is
**colour-coded by role** so the book reads at a glance:

| Tab colour | Section |
|---|---|
| Emerald | Summary / cover |
| Red | Findings (severity, testssl, nuclei, takeovers, bypasses, CVEs) |
| Amber | Exposure / credentials (emails, Cred Stuff, Password Spray, DeHashed, buckets, secrets, files) |
| Teal | Web surface (httpx, katana, gau, IIS) |
| Blue | Recon / discovery (targets, DNS, subdomains, Shodan, Nessus, SSH) |
| Gray | Raw / audit (run data, metrics, credits, errors) |

Highlights among the tabs (front to back):

- **At a Glance**: the FunnelWeb rollup.
- **Metadata**: the engagement and run facts, client/scope, nmap version/command/scan times,
  host count, every stage with its file and line counts, API cost, and integrity (error logs,
  held-for-approval items).
- **External Attack Surface**: the flagship one-page breakdown, a row per host:port of
  everything found about that target, ranked by an **Exposure Score** (open ports plus
  severity-weighted Nuclei). Columns include services and banners, **Certificate Vulnerabilities**
  (testssl), **Vulnerable Headers** (missing security headers), **CVEs** (from Nuclei and Nessus),
  **JS Code** (retire.js), **SSH Audit**, **Shodan/InternetDB**, directories and files, OS, IIS,
  and Nuclei severity counts. It folds in what used to be the separate Targets and Scan Summary
  sheets, so you rarely need the other tabs unless you want just that slice.
- **testssl** (grouped by host) and **nuclei** (identical findings collapsed with a Count).
- **Findings**: CVSS-scored findings (Nessus/cvemap/nuclei) ranked Critical → Low, then a
  divider and non-CVSS quick wins (confirmed takeovers, login portals, 403 bypasses).
- **API surface**: dedicated tabs for API Routes, API Spec Endpoints, GraphQL, Nuclei Network,
  API Protocols, Possible gRPC, Virtual Hosts, and Favicon Pivot.
- **PartyOn (DeHashed)**: per domain: Valid Accounts → Locked Accounts → Combo Lists →
  Unique Emails → Omitted Backups → Breach Records.
- **Cred Stuff** and **Password Spray**: credential-testing result tables (user/password,
  date/time, and outcome: pass / fail / mfa / locked / dead account) imported from PartyOn and
  RAM. Before an attack they show the candidate target-email list instead. The spray password
  list is built at runtime from dated patterns (season/month + year, with and without a symbol),
  company terms, the Password/Welcome classics, and the engagement's custom wordlist, kept short
  and paced to avoid lockouts.
- **Login Portals**: each portal with a derived **Provider** (Self / Microsoft / Okta / Google)
  and **Tech** (SSO / SAML / OAuth) column.
- **Coverage & Confidence**: scan-completeness metrics, so you can judge how much the run
  actually covered before trusting a blank.
- **Burp Target URLs**: the scan target list, ready to import.
- Plus per-source tabs: subdomains, emails (LinkThief), cloud buckets/files, DNS + **DNS Recon
  Audit** + DKIM, domain squatting, FunnelWeb findings, CVEs, IIS recon, JS vulns (retire.js +
  Snyk-enriched), mail/identity + email-spoofability, Shodan, WAF & CDN, ASN/Origin candidates,
  run notes, and API credit accounting.

A finished run can be re-scored and re-built at any time from disk with the **adjudicator** (§10).

---

## 9. API keys

Set in `recon_config.json` or as environment variables (env wins). **Every tool works without
its key, it just skips that source.** Optional per-tool `*_credit_cap` fields default to
uncapped; a credit ledger tracks and reports API spend regardless.

**Search seam** (shared by salt + mercurius/LinkThief; set any one, they fall back in
order; DuckDuckGo is keyless and always available):

| Env var | Config field | Type |
|---|---|---|
| `SERPAPI_KEY` | `serpapi_key` | keyword / Google dork (also Snyk enrichment) |
| `SERPER_API_KEY` | `serper_key` | keyword / Google dork |
| `FIRECRAWL_API_KEY` | `firecrawl_key` | keyword / dork |
| `TINYFISH_API_KEY` | `tinyfish_key` | keyword |
| `BRAVE_API_KEY` | `brave_key` | keyword |
| `TAVILY_API_KEY` | `tavily_key` | semantic |
| `EXA_API_KEY` | `exa_key` | semantic / neural |
| `PARALLEL_API_KEY` | `parallel_key` | research API |
| `SEARXNG_URL` | `searxng_url` | self-hosted meta-search |
| *(DuckDuckGo)* | *(none - keyless)* | keyword fallback |

`search_provider` (config) pins a preferred engine; blank = auto by whichever key is set.

**Enrichment / OSINT:**

| Env var | Config field | Used by |
|---|---|---|
| `SHODAN_API_KEY` | `shodan_api_key` | Shodan host lookup / on-demand scan (InternetDB is free, no key) |
| `SECURITYTRAILS_API_KEY` | `securitytrails_api_key` | origin (historical-A lookup, ~1 credit/domain) |
| `VIRUSTOTAL_API_KEY` | `virustotal_api_key` | origin (passive-DNS corroborator, free) |
| `GRAYHAT_API_KEY` | `grayhat_api_key` | buckets (GrayHatWarfare) |
| `SNOV_CLIENT_ID` / `SNOV_CLIENT_SECRET` | `snov_client_id` / `snov_client_secret` | SnovFall (Snov.io email enum) |
| `DEHASHED_API_KEY` | `dehashed_api_key` | PartyOn (DeHashed) |
| `GITHUB_TOKEN` | `github_token` | trufflehog, gitleaks |

### Recommended keys to set up

Free/cheap first, these meaningfully widen coverage. The cost column is the billing *model*
(free vs paid, one-time vs recurring), **not a price**: prices change, so confirm each against
the provider's current plan.

| Provider | Unlocks | Get it at | Cost (as of Dec 2026) |
|---|---|---|---|
| GitHub PAT | trufflehog/gitleaks org scanning + higher rate limits | github.com/settings/tokens | **Free** |
| ProjectDiscovery Cloud (PDCP) | Chaos subdomain data (subfinder passive source); the CVE stage uses keyless vulnx and needs no key | cloud.projectdiscovery.io → Profile → API Key | **Free** |
| Shodan | host lookups + on-demand scans (InternetDB needs no key) | account.shodan.io/register | Free tier; optional **one-time** Membership upgrade |
| SerpAPI | Google dorking (salt) + LinkedIn email enum (LinkThief) | serpapi.com/pricing | Free tier available; paid plans billed **monthly** |
| Snov.io | domain email enumeration | snov.io/pricing | Free trial plan (recurring credits); paid plans billed **monthly** (3-/12-month options cost less) |
| GrayHatWarfare | cloud bucket/file search (higher tier = more keywords/pages/regex) | grayhatwarfare.com/packages | Limited **free** tier (gives an API key); Premium billed **monthly** (or 3-/12-month) lifts the API result/filter limits; the scrolling API is Enterprise-only |
| DeHashed | breach/credential lookup (via PartyOn) | dehashed.com/api | Paid, a **recurring** subscription is required for the API; pay-per-query credit bundles are also offered |

> Sources (free-vs-paid and billing *model* only, no prices, which change often; confirm each
> against the provider's live page before you buy):
> Shodan Membership is a **one-time** account upgrade
> ([book.shodan.io](https://book.shodan.io/getting-started/platform/),
> [billing](https://account.shodan.io/billing)); PDCP/Chaos keys are **free**
> ([ProjectDiscovery Cloud](https://docs.projectdiscovery.io/cloud/free/overview)); SerpAPI has a
> free tier and **monthly** paid plans ([serpapi.com/pricing](https://serpapi.com/pricing)); Snov.io
> has a free trial plan and **monthly**/multi-month paid plans
> ([snov.io pricing](https://snov.io/knowledgebase/pricing-plans-overview/)); GrayHatWarfare has a
> limited **free** tier and **monthly**/multi-month Premium & Enterprise packages
> ([grayhatwarfare.com/packages](https://grayhatwarfare.com/packages)); DeHashed requires a
> **recurring** paid subscription for API access, with pay-per-query credit bundles also offered
> ([dehashed.com/api](https://dehashed.com/api)). All verified Dec 2026; models, not prices.

### subfinder's own key store (a separate, high-value set)

subfinder keeps its OWN passive-source keys, nigredo does not manage them, and populating that
store is one of the cheapest coverage wins, since **many sources offer free keys**. Keys live in
`~/.config/subfinder/provider-config.yaml` (run `subfinder` once to generate the template).
Sources with free keys include **Shodan, Chaos (PDCP), VirusTotal, Censys, SecurityTrails,
GitHub**; Censys/PassiveTotal use a composite `id:secret` value. See subfinder's own
[provider-config docs](https://github.com/projectdiscovery/subfinder) for the current full source
list and formats (they change across releases).

---

## 10. If a run stops or looks wrong

A run is **resumable**: every tool writes a completion marker, and re-running the same command
continues where it left off instead of re-doing (and re-spending on) finished steps. Power cut,
dropped connection, or a deliberate Ctrl-C, just run the same command again.

To find out whether a run finished and, if not, where it stopped, point the **adjudicator** at the
engagement folder:

```bash
python -m prima_materia.adjudicator --folder results/<engagement>
#   add --audit-only to print the verdict without rebuilding the workbook
```

It reads nigredo's own checkpoints (`state.json` for the scan engine, `recon_state.json` for the
recon engine) and prints a verdict:

- **CLEAN FINISH**: both engines reported completed.
- **UNFINISHED**: one engine was interrupted; it names which one and how far it got, so you know
  a re-run will resume rather than start over. A report produced from an unfinished run is flagged
  **PARTIAL**.

The adjudicator also **rebuilds the workbook from the files on disk**, so even if the live report
step crashed, no work is lost, the raw tool output is still there and gets re-assembled into a
fresh `final_report.xlsx` (with the same cover page and styling as a normal run).

**A scan hangs at "Starting Nmap" (often over a VPN).** Raw SYN packets (`-sS`) frequently do not
traverse a VPN tunnel, so the sweep stalls. Set `sweep_scan_type` to `-sT` (a TCP connect scan) in
the config, or run passive-only (`recon` without `--with-scan`) and run the active scan from a host
with raw-socket egress.

**See also.** `docs/OPERATOR-FIELD-NOTES.md` collects run gotchas distilled from live engagements,
and `docs/SAFE-PRACTICE-TARGETS.md` lists sanctioned targets for practice. An AI-harness skillset
lives in `docs/skills/` (one skill per task/stage).

---
---

# Part II, Technical Reference

*How nigredo is built, for reading the code, auditing it, or changing it.*

---

## 11. Architecture: two engines + a scope firewall

nigredo has **two independent engines** with a hard boundary between them:

| | Recon engine | Scan engine |
|---|---|---|
| Class | `ReconOrchestrator` (`prima_materia/circulation.py`) | `Pipeline` (`prima_materia/athanor.py`) |
| Driven by | **`domains.txt`**: the client's apex domains | **`targets.txt`**: the authorized IPs/CIDRs/hosts |
| Does | passive/OSINT enumeration, crawling, breach lookups | port scan, web probing, fuzzing, vuln checks, TLS/SSH |
| Touches the target actively? | No (discovery only) | Yes |

**The firewall:** domains typed for recon are **recon input only**. They are never resolved to
an IP and handed to the scan/fuzz side, the scan engine is constructed with
`correlate_domains=[]`, so a recon domain never becomes a scanned host on its own. The division
is by **source** (recon domains vs. `targets.txt`), *not* by IP-vs-hostname: a hostname you
deliberately place in `targets.txt` **is** scanned. Every active target is checked against the
authorization allowlist, enforced by `ScopeGuard` in `limbus.py`, before nmap runs; an out-of-scope
target halts the run with a `ScopeViolation`. Which file is that allowlist depends on the entry
point: the config `run` / `campaign` path keeps `scope.txt` as a distinct allowlist checked on top
of `targets.txt`, while the interactive `start` / `engagement` path (and each campaign client) uses
`targets.txt` as both the scan list and the allowlist (scope == targets), so there is no separate
`scope.txt` gate in that path. Either way you can only scan what is in `targets.txt`.

---

## 12. How the data flows

```mermaid
flowchart TD
    subgraph IN["Operator input"]
      T["targets.txt<br/>scan scope: IPs / CIDRs / hosts"]
      D["domains.txt<br/>recon apex domains"]
      S["scope.txt<br/>authorization allowlist"]
    end

    T --> SCAN
    D --> RECON
    S -. authorization gate .-> SCAN

    subgraph SCAN["SCAN ENGINE, Pipeline (phase 0)"]
      W["WebGet (httpx)<br/>-> urls.txt + 403.txt"]
      NM["nmap SYN + deep<br/>-> classify -> probe"]
      NESS["Nessus import + union-merge<br/>+ honeypot/Nessus reconcile (if .nessus)"]
      SH["shodan passive enrich"]
      POOL{{"urls.txt = the single web pool"}}
      FZ["httpx / katana / gau<br/>nuclei (takeover, then full) / ffuf / feroxbuster / nomore403"]
      TL["testssl / sns + IIS recon / ssh-audit"]
      W --> POOL
      NM --> POOL
      NM --> NESS
      NM --> SH
      POOL --> FZ
      NM --> TL
    end

    subgraph RECON["RECON ENGINE, ReconOrchestrator (phase 1/2)"]
      P1["subdomains / submutate / takeover / fqdn_resolve<br/>dnsrecon / dnstwist / dkim / salt<br/>buckets / cloud_enum / trufflehog / gitleaks / FunnelWeb"]
      P2["LinkThief (emails) / PartyOn (DeHashed) / SnovFall (Snov.io)"]
      P1 --> P2
    end

    FIN["FINAL enrichment: on-demand shodan -> cvemap -> PoC lookup<br/>over ALL discovered tech: httpx + shodan (scan) + FunnelWeb (recon)"]
    SCAN --> FIN
    RECON --> FIN
    SCAN --> RPT["report.build_report"]
    RECON --> RPT
    FIN --> RPT
    RPT --> XLSX["final_report.xlsx<br/>(+ scan_summary.xlsx)"]
    XLSX --> ADJ["adjudicator (on demand)<br/>reads the results folder + state -> CLEAN/UNFINISHED verdict<br/>+ rebuilds the workbook from disk"]
```

State is handed from stage to stage through on-disk artifacts (the "wires"): `targets.txt`,
`domains.txt`, `urls.txt`/`403.txt` (the web pool), `results.json` (nmap/probe), the per-tool
`*.json/.jsonl/.csv` outputs, and `state.json`/`recon_state.json`/`phase0_state.json` (resume +
live dashboard). `report.build_report` reads them all and assembles the workbook.

---

## 13. Full run order

### Phase 0, scan engine (`Pipeline.run`)

WebGet (httpx → `urls.txt`/`403.txt`) → nmap **SYN sweep** → Nessus union-merge (if a `.nessus`
is provided) → optional stacked ACK/FIN/NULL/Xmas (off by default) → **Shodan** passive enrich →
nmap **deep** per host → **classify** ports (web/tls/auth/other) → **probe** web endpoints →
`emit_target_files` (sets the web pool to `urls.txt`, or prints a loud `[STOP]` if empty) →
honeypot/Nessus reconcile → Burp live-URL list → TLS-verify → **httpx** (fingerprint) →
**katana** (crawl) → **gau** (recon domains only) → build URL pool → **nuclei** pass 1
(takeover-only) → **nuclei** pass 2 (full, over `urls.txt`) → **ffuf** → **feroxbuster** →
**nomore403** → **testssl** → **sns** (IIS) → **ssh-audit** → write `scan_summary.xlsx`.

Every web/service tool above is wrapped in an isolation helper: if one tool crashes, the rest of
the phase still runs (no more "it ran half the tools and quit").

### Phase 1, recon engine, per domain

dnsrecon → dnstwist → dkim → subdomains → takeover → submutate → fqdn_resolve → salt →
buckets → cloud_enum → trufflehog → gitleaks → **FunnelWeb** (crawler, runs last).

### Phase 2, recon engine, per domain

**LinkThief** (email enum) → **PartyOn** (DeHashed breach/credential lookup, plus optional
Microsoft/Google/Okta credential stuffing with the provider auto-detected) → **SnovFall**
(Snov.io emails).

### Final stage, once, after all domains

Shodan on-demand collect → **cvemap** (CVEs from discovered tech) → PoC cache lookup → optional
**RAM** credential spray (opt-in at the interview, Microsoft/Entra or Okta, provider auto-detected
from MX + the M365 realm check, paced to avoid lockouts) → `build_report` → `final_report.xlsx` +
a `.campaign_complete` marker.

> The interactive `start` path runs a **discovery pre-pass** (subfinder + WebGet) *before* phase
> 0, so the recon engine then skips re-enumerating subdomains. The campaign child path has no
> pre-pass, so it runs the full subdomain enumeration inside the recon engine instead.

---

## 14. The web pool (single-pool design)

The web fuzzers run off **one** list, authored by **WebGet** (`assay.py`):

1. WebGet correlates `targets.txt` (its IP spine, CIDRs expanded) with discovered subdomain
   names, applies an in-scope re-resolution gate, and lets **httpx** decide liveness. A host
   gets a line in **`urls.txt`** only for the scheme(s) httpx confirmed live; 403 responders
   are also recorded in **`403.txt`**.
2. `Pipeline` picks up `urls.txt` as the single web pool (`paths["web_urls"]`). **ffuf**,
   **feroxbuster**, and the full **nuclei** pass all read it. **nomore403** reads the 403 set
   (WebGet's `403.txt` unioned with the 403s ffuf/feroxbuster turned up).
3. **There is no fallback.** If `urls.txt` comes out empty, a loud `[STOP]` banner explains why
   and the web tools skip cleanly rather than silently doing nothing. (The old "fair-game pool"
   and its fallbacks were removed, one pool, one source of truth.)

---

## 15. Tool inventory

### Recon engine, Phase 1

| Tool | Purpose |
|---|---|
| dnsrecon | DNS records + AXFR zone-transfer attempts |
| record_audit | passive public-record audit + mail/identity provider fingerprint (MX/SPF/DMARC) and an email-spoofability scorecard |
| dnstwist | registered lookalike / typosquat domains (+ WHOIS/NS backfill) |
| dkim | DKIM selector brute-force over a bundled 837-selector list (from [ACK-J/MailFail](https://github.com/ACK-J/MailFail), AGPL-3.0) |
| subdomains | passive + resolved subdomain enum (subfinder → shuffledns → dnsx) |
| takeover | subdomain-takeover checks (nuclei `-tags takeover`) |
| submutate | learns the target's naming vocabulary, mutates, re-resolves + validates |
| fqdn_resolve | 2-of-3 (dnsx/Nessus/dig) confirmed FQDN↔IP scope tiers |
| salt | SerpAPI filetype/dork document discovery + metadata & secret extraction |
| buckets | GrayHatWarfare cloud bucket/blob enumeration (offset-paged by subscription tier) |
| cloud_enum | active AWS/Azure/GCP bucket brute-force |
| trufflehog | GitHub org secret scanning with live verification |
| gitleaks | clones the org's public repos and scans their history |
| FunnelWeb | headless crawler (patchright) → JS/PHP harvest → jsluice/retire.js/semgrep/secrets/login-detect + cloud-bucket detection |

### Recon engine, Phase 2

| Tool | Purpose |
|---|---|
| LinkThief (`mercurius`) | LinkedIn employee → email enumeration via SerpAPI |
| PartyOn (`partyon`) | DeHashed breach/credential lookup via the external `PartyOn.py` (optional Microsoft/Google/Okta spray) |
| SnovFall (`snov`) | Snov.io domain email search |

### Recon engine, Final stage

| Tool | Purpose |
|---|---|
| cvemap | maps discovered technology/versions to CVEs (via keyless ProjectDiscovery vulnx) |
| cache | looks up public PoCs for those CVEs (records URLs only) |

### Scan engine, Phase 0

| Tool | Purpose |
|---|---|
| nmap | SYN sweep, service/deep `-sV -sC`, optional ACK/UDP/stealth |
| classifier | tags open ports as web / tls / auth_surface / other |
| probe | confirms scheme with curl (records redirects, does not follow cross-host) + TLS handshake |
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

---

## 16. Configuration schemas

Two config schemas, one file:

- **`Config`** (`canon.py`), phase-0 scan settings: nmap phase params, nuclei/ffuf/feroxbuster/
  testssl knobs, and the WebGet (`hostval_*`) settings.
- **`ReconConfig`** (`recipe.py`), phase-1/2 settings: domains file, API keys/toggles, and
  the PartyOn/GrayHat/cloud_enum/FunnelWeb options.

In a normal engagement or campaign, a **single `recon_config.json`** is loaded by *both* schemas , 
each tolerates the other's keys, so there's no "unknown key" noise. Environment variables win over
file values for secrets.

Campaign children are launched one per client as:

```bash
python -m prima_materia recon --config results/<client>/recon_config.json --no-prompt --with-scan --yes
```

---

## 17. The report pipeline

Tools write per-host / per-domain files into the engagement folder; `report.build_report`
(`rubedo.py`) reads them and assembles `final_report.xlsx`. The build is deliberately layered:

1. **Collectors**: one per data source, read the raw files and return rows. Each is wrapped so
   a single collector failing cannot sink the workbook (guaranteed-save wrapper).
2. **Shared styling** (`illumination.py`) is the single source of truth for the look: dark header,
   frozen header row, zebra banding (a conditional-formatting rule on big sheets so it stays
   O(1)), auto-fit widths, and empty-sheet notices.
3. A **restyle pass** adds the client/date banner to every sheet and marks header-only sheets.
4. A **reorder** puts a fixed front block first (At a Glance, Metadata, External Attack Surface, Findings, …), everything
   else alphabetical, raw tabs last.
5. A **final polish** colours every tab by category and builds the clickable **Contents** cover
   page (headline counts + severity legend + hyperlinked tab index), pinned to the front.
6. The raw log/data files are **embedded into the `.xlsx` archive** as a travelling backup.

testssl is read from its flat `--csvfile` output in preference to the nested pretty-JSON
(`scan_summary.iter_testssl_endpoints` selects the source and normalises both to the same finding
shape). The scan engine's own triage workbook, `scan_summary.xlsx`, is built separately by
`distillation.py`.

---

## 18. The privilege model

nmap's raw scans (`-sS`, stealth, `-sU`, `-O`) need raw sockets, but running the whole pipeline
as root is a needless escalation risk. Instead `setup.sh` grants **only nmap** the `cap_net_raw`
capability, so `nigredo.sh` runs as **your normal user**: nothing escalates to root, subfinder
reads *your* `~/.config` keys, and output files are owned by you. The grant is:

```bash
sudo setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip $(which nmap)
```

**Re-apply it after every nmap upgrade** (apt replaces the binary and wipes the capability). The
run-time preflight **hard-stops the run** (printing the exact `setcap` command) before any
scanning if the capability is missing, so you fix it up front rather than failing mid-scan. You
*can* still run under `sudo` if you prefer (the capability is then moot); in that case `setup.sh`'s
optional `/usr/local/bin` symlinks keep Go tools (`~/go/bin`) resolvable on root's stripped `PATH`.

---

## 19. Repository layout

```
nigredo/
├── README.md              # this file
├── LICENSE                # GNU AGPL-3.0
├── nigredo.sh             # uv launcher (runs as your user; no auto-sudo)
├── run.py                 # entry point
├── setup.sh               # installer
├── requirements.txt
├── prima_materia/         # the package (engines, tools, config, report)
├── FunnelWeb.py + js_harvest.py / php_harvest.py / jsluice_scan.py / ...   # bundled crawler + sub-scanners
├── tests/                 # test suite (+ tests/README.md)
└── docs/
    ├── dev/               # technical docs (architecture, data flow, manifest, commands, setup)
    ├── skills/            # AI operator skillset (one SKILL.md per task/stage)
    ├── OPERATOR-FIELD-NOTES.md    # operator run gotchas (field reference)
    └── SAFE-PRACTICE-TARGETS.md   # sanctioned practice targets (learning on-ramp)
```

---

## 20. Development docs

Technical documentation lives in [`docs/dev/`](docs/dev/): architecture and internals
(`ARCHITECTURE.md`), the data-flow walkthrough (`DATA_FLOW.md`), the module manifest
(`MANIFEST.md`), the external-command reference (`COMMANDS_REFERENCE.md`), and setup internals
(`SETUP.md`). The test suite runs without pytest:

```bash
python tests/run_all.py
```

---

## About the name

Alchemy's *nigredo* is the **blackening**: the first stage of the magnum opus, where matter is
broken down to its base before anything can be rebuilt from it. That's the tool's job: decompose a
target's external surface into its raw components so an operator can make sense of it. The package
is `prima_materia`, the "base matter" the work begins from. A few internal tools wear that flavor
as display names, **WebGet**, **SnovFall**, **LinkThief**, **PartyOn**, **FunnelWeb**: mapped to
their functions in the code.

## License

Copyright (C) 2026 Fulcanelli Rosetta.

nigredo is free software, licensed under the **GNU Affero General Public License v3.0**
(AGPL-3.0), full text in [`LICENSE`](LICENSE). In plain terms:

- You may **use, study, modify, and redistribute** it.
- If you distribute a modified version, **or run a modified version as a network/hosted
  service**, you must release your **complete source** under this same license.
- You must **keep the copyright and license notices** intact. The AGPL's attribution
  requirement means you cannot strip the authorship or **pass this work off as your own**.

This is a deliberate choice: the tool stays open and anyone may build on it, but nobody can take
it closed-source, rebrand it, or claim it as theirs without honoring the license.

> **Program notice** (AGPL "how to apply" stanza):
> ```
> nigredo, a two-engine recon and active-scan orchestrator for authorized penetration testing.
> Copyright (C) 2026 Fulcanelli Rosetta
>
> This program is free software: you can redistribute it and/or modify it under the terms of
> the GNU Affero General Public License as published by the Free Software Foundation, either
> version 3 of the License, or (at your option) any later version.
>
> This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY;
> without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.
> See the GNU Affero General Public License for more details.
>
> You should have received a copy of the GNU Affero General Public License along with this
> program. If not, see <https://www.gnu.org/licenses/>.
> ```

### Third-party components

nigredo incorporates, or derives data and patterns from, a few open-source
projects, each used under its own license. Full copyright and permission text is
in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md). In brief:

- Secret-detection ruleset in `secret_scan.py` is derived from
  [gitleaks](https://github.com/gitleaks/gitleaks) (MIT) and
  [SecretFinder](https://github.com/m4ll0k/SecretFinder) (GPL-3.0).
- The bundled DKIM selector list (`dkim_selectors.txt`) is from
  [ACK-J/MailFail](https://github.com/ACK-J/MailFail) (AGPL-3.0).
- The cloud bucket mutation list (`prima_materia/cloud_enum_mutations_basic.txt`)
  is a subset of [cloud_enum](https://github.com/initstring/cloud_enum) (MIT).
