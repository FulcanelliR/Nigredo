# nigredo — command reference

All verbs run from the repo root. `nigredo.sh <verb>` wraps `uv run python run.py <subcommand>`
(and `uv run python -m prima_materia.adjudicator` for the adjudicator). The raw equivalents are
`python run.py <subcommand>` or `python -m prima_materia <subcommand>`.

## Table of contents
- [Subcommands](#subcommands)
- [Launcher (nigredo.sh) verbs](#launcher-nigredosh-verbs)
- [Flags](#flags)
- [Campaign mode (many clients)](#campaign-mode-many-clients)
- [Single-tool / manual mode](#single-tool--manual-mode)
- [Exact external commands each tool runs](#exact-external-commands-each-tool-runs)

## Subcommands

`python -m prima_materia <cmd>` (launcher verb in parentheses):

| Command | Purpose |
|---|---|
| `engagement-init` (`init`) | Scaffold **all** input files. Preserves existing configs; refreshes an unfilled `targets.txt`. |
| `engagement` (`start`) | The main run. Menu + domains + a setup interview up front, then runs unattended. |
| `recon -c cfg [--with-scan]` | Run the recon engine. `--with-scan` runs phase 0 first — this is the campaign child command. |
| `run -c cfg` | Active-scan `Pipeline` only. |
| `recon-init` | Scaffold `recon_config.json` + `domains.txt`. |
| `campaign {init,configure,run,status}` | Multi-client orchestration. |
| `report -c cfg [-o out]` | Rebuild `final_report.xlsx` from what's already on disk. |
| `install-missing` (`tools`) | Interactive external-tool installer. |
| `prima_materia.adjudicator --folder P [--audit-only]` | Score a finished run and rebuild the workbook; emits a CLEAN/UNFINISHED verdict. |

## Launcher (nigredo.sh) verbs

```
init                        # engagement-init
start                       # engagement
campaign-init <c1> <c2>     # campaign init  (no names → prompts for them)
campaign-configure          # campaign configure   (--mode each | --mode same)
campaign-run --all          # campaign run    (or name clients; --max-parallel N, --dry-run)
campaign-status             # campaign status
tools  (alias install-missing)
adjudicator --folder P      # prima_materia.adjudicator  (--audit-only; extra flags forwarded as-is)
```

nigredo runs as the **normal user**, no auto-sudo (nmap gets a capability instead — see `setup.md`).
To force root anyway: `sudo -E env "PATH=$PATH" ./nigredo.sh start`.

## Flags

On the run commands:

- `--dry-run` — print the commands, run nothing. Use this to show the user exactly what a run would do without sending a packet. **Caveat:** a dry-run currently still writes completion markers + `state.json` into `results/<engagement>/`, so a later live run will resume-skip those steps. Clear that folder (or use a throwaway engagement name) before a real run.
- `--yes` — accept phase-0 tool prompts. (The `-y` alias is `setup.sh` only, not the run commands.)
- `--no-prompt` — fully unattended: don't pause between tools. Per the manual the operator still makes the up-front choices first (see below), then walks away.
- `--manual` — single-tool mode (see below).
- `-c <cfg>` / `--config <cfg>` — point at a `recon_config.json`.
- `-o <out>` — (on `report`) output path for the rebuilt workbook.

### The normal run is interactive up front, then unattended

Per the manual (§4): `./nigredo.sh start` → **pick "Everything" from the menu, enter the recon domain(s), walk away.** The menu, the domain prompt, and the setup interview are the intended up-front operator choices; everything after them runs unattended (that's what `--no-prompt` governs). This is the documented way — drive it interactively; don't try to pipe it.

**CI / background only (no human at the keyboard):** feed the up-front answers on stdin:
```bash
printf '1\n<client-domain>\n' | python run.py engagement -c config.json -r recon_config.json --yes --no-prompt
```
`1` = "Everything"; the domain names the output folder and seeds gau/FunnelWeb. Gotcha: on a non-TTY with nothing fed, the menu reads EOF and the run quits with exit 0 — a silent no-op that looks like success, so if you automate it, feed stdin and confirm it actually ran.

## Campaign mode (many clients)

For several clients in one sitting:

```bash
./nigredo.sh campaign-init        # make results/<client>/ folders (targets.txt, domains.txt, per-client recon_config.json)
./nigredo.sh campaign-configure   # run the setup interview per client   (--mode same | each)
./nigredo.sh campaign-run         # launch them, one subprocess per client   (--max-parallel N, default 3)
./nigredo.sh campaign-status      # where each client stands
```

`campaign run` classifies clients (ready / no-recon-domains / **no-targets** / completed / partial),
**refuses** any client with an empty `targets.txt`, and won't re-run a completed client without
`--force`. A live TUI dashboard shows per-client progress; press `q` to detach (run keeps going);
`--no-dashboard` prints plain completion lines.

Each campaign child is launched as:
```bash
python -m prima_materia recon --config results/<client>/recon_config.json --no-prompt --with-scan --yes
```
A single `recon_config.json` is loaded by *both* the scan (`Config`) and recon (`ReconConfig`)
schemas; each tolerates the other's keys. Environment variables win over file values for secrets.

## Single-tool / manual mode

`--manual` runs a single phase-0 tool in isolation (the `standalone` module). Use it to re-run or
test one tool against the engagement's existing target files without driving the whole pipeline.
To test one external tool's raw invocation by hand, use the exact commands below.

## Exact external commands each tool runs

Example values: `DOMAIN=client.com`, `URL=https://client.com/admin/`,
`OUTDIR=results/client.com`, `ORG=ClientOrg`, `HOST=host.client.com`. Flags in `<angle brackets>`
are conditional. Full source references are in the repo's `docs/dev/COMMANDS_REFERENCE.md`.

### Phase 0 — active scan

```bash
# ffuf (directory discovery; feeds feroxbuster)
ffuf -u https://client.com/FUZZ -w <wordlist> -mc 200,204,301,302,307,308,401,403,405,500 \
     -ac -k -t 40 -rate 0 -o $OUTDIR/ffuf_client.com.json -of json \
     <-x PROXY> <-e .php,.html,.txt,.asp,.aspx,.jsp,.json>
# wordlist s/m/l → raft-small/medium/large-directories.txt ; -ac = auto-calibrate

# feroxbuster (recursive content discovery)
feroxbuster -u https://client.com/admin/ -w <wordlist> -t 10 -d 3 \
     <--auto-tune --rate-limit 50 | --rate-limit 50 | --auto-tune> \
     --scan-limit 3 --insecure --json -o $OUTDIR/feroxbuster_<hp>_<label>.json \
     <-s 200,204,301,302,307,308,401,403,405,500> <-x .php,html,txt,asp,aspx,jsp,json> <--proxy PROXY>
# auto_tune_capped needs feroxbuster >= 2.13.1 (older rejects --auto-tune + --rate-limit)

# nuclei (vuln templates over live URLs)
nuclei -l $OUTDIR/web_urls.txt -rl <rate> -o $OUTDIR/nuclei.txt \
     -jsonl-export $OUTDIR/nuclei.jsonl <-tags takeover> <-ss <strategy>> \
     <-stats -stats-interval 60> <-proxy PROXY>

# nomore403 (403 bypass over ferox/ffuf 403 URLs) — input is a URL LIST via STDIN
cat $OUTDIR/nomore403_targets.txt | nomore403 --jsonl -o $OUTDIR/nomore403.jsonl \
     <-k verbs,verbs-case,headers,endpaths,midpaths,double-encoding,...> \
     <-x PROXY> <-f $OUTDIR/nomore403_safe_payloads>
# -k list is the SAFE set (state-changing methods stripped). MANUAL single URL: nomore403 -u <URL> -v

# testssl (TLS audit, per host)
testssl.sh --quiet --warnings batch --logfile $OUTDIR/testssl_<safe>.log \
     <--jsonfile-pretty $OUTDIR/testssl_<safe>.json> <host:port>

# sns (IIS short-name scanner)
sns --check -u https://client.com/admin/ -t <threads> <extra>

# ssh-audit
ssh-audit -j -p 22 <extra> host.client.com

# IIS recon probe
curl -s -k -I --http1.0 --max-time <t> <-x PROXY> https://client.com/admin/

# nmap reconcile (directed re-probe of Nessus ports)
nmap -sT -Pn -sV <ports> <host>
nmap -sT -Pn --script banner <ports> <host>
```

### Phase 1 — recon / OSINT (driven by domains.txt)

```bash
subfinder -d client.com -all -recursive -silent
dnsrecon -d client.com -t std,axfr <...>
dnstwist --registered --format json <--whois> <--nameservers NS> --output $OUTDIR/dnstwist.json client.com
httpx -l <list> -json -silent -nc <-rate-limit N> <...>            # liveness / host validation
cvemap -product <product> -json -silent                            # CVE lookup per product
python <cloud_enum.py> -k <keyword> -l <logfile> <-qs> <-m MUTATIONS -b MUTATIONS> <extra>
exiftool -json -r <fields> $OUTDIR/files/                          # metadata from downloaded docs
# DKIM: internal python resolver over the bundled dkim_selectors.txt (837 selectors), no external binary
```

### Phase 1 — GitHub org secret scanning

```bash
trufflehog github --org=ClientOrg --json <--token=***> <--include-members> \
     <--issue-comments --pr-comments --gist-comments>
# gitleaks only scans LOCAL clones:
git clone --quiet <--depth N> <clone_url> <dest>
gitleaks git <dest> --report-format json ...
```

### Phase 1/2 — crawler + email/breach

```bash
# FunnelWeb (Playwright/patchright crawler, one per target)
python FunnelWeb.py --url https://target/ <--workers N> <--rate-limit R> <--proxy P> <--stealth>
# NOTE: delete stale results/<client>/**/frontier.json before a re-run (resume fix)

# emailenum / snov / partyon are API-driven (SerpAPI / Snov.io / DeHashed) — no single CLI line
```

### Quick reachability check (debug nomore403 / feroxbuster first)

From the **same box** nigredo runs on, against one of the exact 403 URLs:
```bash
curl -k -m 10 -sS -o /dev/null -w "%{http_code} %{time_total}s\n" https://client.com/admin/
# hang/timeout → host unreachable from this box (routing/DNS/firewall), NOT a tool bug
# instant code  → host reachable; the tool is doing something else — dig into that tool
```

### A hostname that resolves off your target IPs (CDN / proxy-fronted)

nigredo has **no CDN detection**. If a `targets.txt` hostname resolves to an IP that isn't in your target IP spine (e.g. a Cloudflare edge), two things happen independently:
- The web-pool gate (`host_validation.py`) re-resolves names and keeps only those pointing at a target IP, so the hostname is dropped from `urls.txt` → the socket web tools (httpx/nuclei/ffuf/testssl) skip it.
- But nmap still scans the hostname (`ScopeGuard` authorizes the hostname *string*, not the resolved IP), so you can end up actively scanning a third-party / CDN IP — noise, and possibly outside authorization.

To actually test the app behind it: put the **origin IP** in `targets.txt` (and have the client allowlist your scan source). FunnelWeb's headless browser can still reach the app *through* the proxy, so on a fronted target its crawl is often the only real web content.
