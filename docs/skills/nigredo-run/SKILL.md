---
name: nigredo-run
description: >-
  Drive a Nigredo recon run end to end and safely: set up a scope-safe config (passive domains vs
  active targets), supply keys via env, dry-run to prove the plan, then launch to produce one
  consolidated final_report.xlsx. Use when asked to run/launch a Nigredo engagement, a capstone
  full run, or a recon against given scope.
---

# Run a Nigredo recon

## 1. Scope-safe setup (the safety step)
```
cd <clone> ; python -m prima_materia recon-init        # writes recon_config.json + domains.txt
```
- `domains.txt` = apex domains for the **passive** engine (OSINT only, never scanned). Put real
  clients here.
- `results/<engagement>/targets.txt` = the **active** scan scope (phase-0). Put ONLY hosts you
  own / are authorized to actively scan (e.g. the lab droplet IP).
- Set `engagement_name`, `output_dir`, `domains_file` in `recon_config.json` (load/edit via
  `ReconConfig.load().dump()`).
The active engine is scope-guarded to `targets.txt`; a passive-only domain can never be active-scanned.

## 2. Keys + caps (env only)
Export what you have: `SERPAPI_KEY`, `SERPER_API_KEY`/`EXA_API_KEY`/… (search seam),
`SECURITYTRAILS_API_KEY`, `VIRUSTOTAL_API_KEY`, `SHODAN_API_KEY`, `GRAYHAT_API_KEY`,
`DEHASHED_API_KEY`, `SNOV_CLIENT_ID/SECRET`, `GITHUB_TOKEN`. Missing-key stages skip gracefully.
Tighten `serpapi_credit_cap` (and peers) for a demo; mercurius `--max-results` is uncapped, so the
cap is what bounds SerpApi spend. Confirm external tools are on PATH first
(nmap/httpx/katana/nuclei/ffuf/feroxbuster/subfinder/dnsx/testssl.sh + the standalones); any
missing just skip.

## 3. Dry-run, then launch
```
python -m prima_materia recon --with-scan --no-prompt --yes --dry-run -c recon_config.json
```
Read the plan: confirm `[phase0] scan target(s) from targets.txt` lists ONLY your owned scope and
`[scope] N targets validated against allowlist`; confirm the passive preflight ready/skip list.
Then drop `--dry-run` to run for real (long — background it; the active web stages only populate
after nmap discovers ports). Omit `--with-scan` for a passive-only run (skips phase-0/nmap
entirely — the fallback when raw scans are VPN-blocked; the active engine is validated separately).

## 4. Pace to the target
Active stages against a small/CDN-fronted/DB-heavy target: keep nuclei_network at its `-rl 50`
default (+ backoff), watch p95 latency, and expect a WordPress origin to saturate at a few req/s.
A graceful stop (SIGTERM) still builds a `final_report.partial.xlsx`. The real output is
`results/<engagement>/final_report.xlsx` → hand to nigredo-interpret.
