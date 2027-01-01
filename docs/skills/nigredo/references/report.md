# nigredo — reading the report and diagnosing a run

Two workbooks land in `results/<engagement>/`:

- **`scan_summary.xlsx`** — a triage worktop written by the scan engine (phase 0), built by `scan_summary.py`.
- **`final_report.xlsx`** — the consolidated deliverable, built by `report.build_report`. Written
  under a guaranteed-save wrapper (one failing sheet can't sink the file), and the raw log/data
  files are **embedded inside the `.xlsx` archive** as a travelling backup — extract with any unzip tool.

## The cover page

`final_report.xlsx` opens on a **Contents** sheet: an engagement banner (client + scan date),
headline counts (targets, findings, harvested emails, spray list, cloud files, subdomains), a
severity colour legend, and a clickable index of every tab. Tabs are **colour-coded by role**:

| Tab colour | Section |
|---|---|
| Emerald | Summary / cover |
| Red | Findings (severity, testssl, nuclei, takeovers, bypasses, CVEs) |
| Amber | Exposure / credentials (emails, spray, DeHashed, buckets, secrets, files) |
| Teal | Web surface (httpx, katana, gau, IIS) |
| Blue | Recon / discovery (targets, DNS, subdomains, Shodan, Nessus, SSH) |
| Gray | Raw / audit (run data, metrics, credits, errors) |

## Key tabs

- **At a Glance** — the FunnelWeb crawler rollup.
- **Findings** — CVSS-scored findings (Nessus/cvemap/nuclei) ranked Critical → Low, then a divider
  and non-CVSS quick wins (confirmed takeovers, login portals, 403 bypasses).
- **Targets** grid + **Hosts by Port** — nmap + Nessus, with a certificate column from TLS findings.
- **PartyOn (DeHashed)** — per domain: Valid Accounts → Locked Accounts → Combo Lists →
  Unique Emails → Omitted Backups → Breach Records, plus a raw-results tab.
- **Spray List** — consolidated password-spray candidates from every email source (incl. DeHashed
  breach addresses), filtered to the client domain(s).
- **Burp Target URLs** — the scan target list, ready to import into Burp.
- Per-source tabs: testssl, subdomains, emails (LinkThief), cloud buckets/files, DNS + DKIM, domain
  squatting, FunnelWeb findings, CVEs, IIS recon, JS vulns (retire.js + Snyk-enriched), login
  portals, run notes, and API credit accounting.

## Report pipeline (how the book is built)

`report.build_report` (`report.py`) reads the per-host/per-domain files and assembles the workbook
in layers: collectors (one per source, each wrapped so one failure can't sink the book) → shared
styling (`sheetstyle.py`) → a restyle pass (client/date banner on every sheet) → a reorder (fixed
front block, then alphabetical, raw tabs last) → a final polish (tab colours + the clickable
Contents cover). Rebuild it anytime from disk with `report -c cfg` or the adjudicator.

testssl is read from its flat `--csvfile` output in preference to the nested pretty-JSON
(`scan_summary.iter_testssl_endpoints` normalises both to one finding shape).

## If a run stops or looks wrong

A run is **resumable**: every tool writes a completion marker, so re-running the same command
continues where it left off instead of re-doing (and re-spending on) finished steps. Power cut,
dropped connection, deliberate Ctrl-C — just run the same command again.

To find out whether a run finished and where it stopped, and to rebuild the workbook from disk even
if the live report step crashed:

```bash
python -m prima_materia.adjudicator --folder results/<engagement>
#   add --audit-only to print the verdict without rebuilding the workbook
```

It reads nigredo's checkpoints (`state.json` for the scan engine, `recon_state.json` for recon) and
prints a verdict:
- **CLEAN FINISH** — both engines reported completed.
- **UNFINISHED** — one engine was interrupted; names which and how far it got, so you know a re-run
  will resume rather than start over. A report produced from an unfinished run is flagged **PARTIAL**.

The adjudicator rebuilds the workbook from the files on disk, so even if the report step crashed, no
work is lost — the raw tool output is still there and gets re-assembled into a fresh
`final_report.xlsx` with the same cover page and styling.

### Common "looks wrong" causes
- **Empty web section / no ffuf/ferox/nuclei results** — WebGet's `urls.txt` came out empty (nothing
  live), so the web tools skipped by design (there is no fallback pool). Look for the `[STOP]` banner
  in the run log. Confirm reachability from the same box: `curl -k -m 10 -sS -o /dev/null -w "%{http_code}\n" <URL>`.
- **Run hard-stops before scanning** — nmap is missing `cap_net_raw`; apply the `setcap` grant the
  preflight prints (see `setup.md`). Common after an nmap upgrade.
- **A source is blank in the report** — its API key isn't set; every key is optional and a missing
  one just skips that source (see the key table in `setup.md`).
- **FunnelWeb won't resume cleanly** — delete stale `results/<client>/**/frontier.json` before re-running.
- **Tests:** `python tests/run_all.py` (the suite runs without pytest).
