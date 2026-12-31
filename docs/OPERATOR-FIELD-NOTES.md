# Nigredo — Operator Field Notes (running engagements)

Hard-won operational knowledge for *driving* Nigredo on a real engagement. This
complements the skills and focuses on the traps that silently cost you data or
time. (Distilled from live-run notes; sanitized — no dev/test-harness process.)

## 1. The two engines — get this right first

- **`domains.txt` = PASSIVE OSINT** (recon phases 1/2). Never touches the
  target's own servers; safe for real clients; not scope-gated (OSINT needs
  freedom to find hidden surface).
- **`targets.txt` = ACTIVE scan scope** (phase 0). The scope guard validates
  every active target against this allowlist; put ONLY hosts you own or are
  explicitly authorized to scan. Active phase-0 runs ONLY with `--with-scan`.
- Real client apex -> `domains.txt`; owned/authorized host -> `targets.txt`.
  The active engine structurally cannot reach a passive-only domain.

## 2. Non-interactive run recipe

- `recon` reads its inputs from `recon_results/<engagement>/`, not the repo
  root. Drop `config.json`, `domains.txt`, `targets.txt`, `scope.txt`,
  `recon_config.json` there.
- **Always `--dry-run --no-prompt` first.** It prints the preflight ready/skip
  table and the exact command per stage — no execution, no quota spent. Confirm
  the active targets are ONLY your scope and that you see
  `[scope] N targets validated against allowlist`, then drop `--dry-run`.
- `--no-prompt --yes` for a hands-off live run.
- **PATH matters.** If the venv bin, Go bin, and `~/.local/bin` aren't on PATH,
  preflight prints `[SKIP] (missing binaries)` even for tools that ARE installed.

## 3. Install traps that leave stages empty

- A tool whose install step failed silently produces **nothing** at runtime —
  easy to miss the one `[SKIP] missing binary` line mid-run. After setup, scan
  the preflight table for `[SKIP]` and confirm every stage you need is ready.
- No-sudo installs: `dnsrecon`, `dnstwist`, `semgrep` are pip-installable.
  `nmap` needs `cap_net_raw` to scan without sudo.
- Wordlists: the curated default list drives tech-targeting; the heavier
  per-stack lists may not auto-fetch on a fresh/non-interactive install — fetch
  them if you want the deep second pass.

## 4. Coverage gotchas (silent data loss)

- The active web-fuzz pool (nuclei / ffuf / feroxbuster / 403-bypass) comes
  ONLY from validated web URLs. No validated URL -> those stages skip.
- **An IP-only target** with open 80/443 often gets NO web-fuzz, because host
  validation feeds a hostname list. Scan via a resolvable name instead. For a
  bare IP or loopback, `<ip>.nip.io` resolves to that IP on public DNS, so you
  can validate a web target by name.
- **A CDN-fronted name** (resolves only to CDN IPs) is correctly SKIPPED for
  active scanning ("scan the origin directly"). Recover the origin IP (origin
  stage / historical DNS) and scan that instead, if it's in scope.
- Completion markers skip already-done work. For a truly fresh re-scan, remove
  the engagement's results directory first.

## 5. Pacing — the knobs that actually matter

- **nuclei effective rate = min(rate_limit, max_rate_limit).** Raising one
  alone is a no-op — raise BOTH. The low default is deliberate politeness and
  is correct for real clients.
- **feroxbuster per-host load = rate x scan-limit** (the rate limit is
  per-directory). Keep depth modest — deep + unbounded recursion is a
  multi-hour runaway. `--auto-tune` starts AT the ceiling then throttles down,
  so for real clients keep the ceiling LOW (~5-10); high ceilings (~150) are
  for your own infrastructure only.
- A per-pass **time limit is a runaway safety net, not a coverage guarantee**.
  On a throttled target the timer expires with near-zero coverage — that's the
  throttling, not success.
- **WAF'd target:** go low-and-slow per-minute (nuclei `-rlm`, very low ferox
  rate), report coverage as partial, and use authorized proxy egress if you
  have it. Don't burst to "measure" the limit — that just earns a ban.

## 6. Cost / key map

- **Free + keyless:** CVE lookup (anonymous), Shodan InternetDB (cached tech,
  sends no packets to the target), and search fallbacks (DuckDuckGo, Wayback
  CDX, crt.sh).
- **Metered / paid:** the primary search provider is the richest path (people
  dorking + paginated filetype dorks) — cap `max_results` to conserve credits;
  SecurityTrails free tier is best spent on origin historical-A records and
  subdomains; bucket search and breach lookup are their own keys.
- The search seam **auto-selects whichever provider key is set**, with
  fallback, so one provider being cut off isn't fatal. Keys come from
  environment/config only — never in a command line or a file you share.

## 7. Reading the report

- Start at the **At-a-Glance** sheet. A stage that found nothing = an empty
  tab, not a failure.
- Triage: separate benign false positives (public contact emails, CDN beacon
  tokens) from real findings; weigh pattern vs reality (a short demo-looking
  secret vs a real-length live key); vendored-library CVEs are fixed by
  updating the library, not hand-editing; a local path in a finding is not a
  live URL.
- The `nigredo-interpret` skill has the full triage checklist.

## 8. Startup dependency audit

- Every live run (`run`, `recon`, `engagement`, `campaign run`, but not
  `--dry-run` and not the scaffold/report/status commands) first checks the
  installed third-party packages against the Python advisory database with
  pip-audit.
- If a package has a known advisory, the tool warns, upgrades the affected
  package(s) to a patched release, and restarts itself so the patched versions
  are the ones actually loaded. You will see one `[dep-audit] upgrading ...`
  line followed by a restart.
- If the check cannot run (pip-audit not installed, or no network) or an
  upgrade fails, the run stops and asks you to accept the risk before it
  continues. Nothing scans until you do.
- OPSEC: the check makes ONE outbound call from the box to the advisory
  database per run. On an engagement box where that is unwanted, disable it
  with `--no-dep-audit` or `export NIGREDO_NO_DEP_AUDIT=1`, and run the audit
  yourself between campaigns instead.
- Non-interactive / campaign runs cannot answer the prompt. Pass
  `--accept-dep-risk` to let them proceed past a failed check or upgrade, or
  `--no-dep-audit` to skip the step entirely.
- To refresh everything to the newest patched releases by hand (for example
  before a campaign), bypassing already-satisfied pins:
  `pip install -U --upgrade-strategy eager -r requirements.txt`. To only scan
  without upgrading: `pip-audit` (exit code 1 means something is vulnerable).

---
Operator-facing distillation only. No build/validate/publish process, no lab or
infrastructure specifics.
