---
name: nigredo
description: >-
  Drive nigredo (Python package prima_materia), a two-engine recon + active-scan
  orchestrator that runs an entire AUTHORIZED external pentest from one command:
  passive OSINT/recon across a client's domains, an authorized active scan of
  in-scope hosts, and a single consolidated final_report.xlsx. Use this skill
  whenever the user wants to run, resume, configure, troubleshoot, or read the
  output of nigredo / prima_materia / the nigredo.sh launcher, OR describes that
  signature workflow — "run the engagement", "scan these targets and give me the
  workbook", set up targets.txt / scope.txt / domains.txt, a campaign across
  several clients, a run that stopped and needs resuming, or adjudicating a
  finished run. Also use when the user is in the nigredo repo (nigredo.sh,
  run.py, a prima_materia/ package) and wants to operate it. This skill is for
  DRIVING the nigredo tool specifically; it is not a general recon methodology —
  for ad-hoc single-tool technique (subfinder, nuclei, ffuf on their own) prefer
  the relevant offensive-* methodology skill instead.
---

# nigredo

`nigredo` (Python package `prima_materia`) is one resumable, scope-gated orchestrator that drives an authorized external engagement end to end and folds ~30 wrapped tools (nmap, subfinder, httpx, nuclei, ffuf, feroxbuster, nomore403, testssl, katana, gau, trufflehog, gitleaks, DeHashed, Snov.io, a headless crawler, and more) into a single multi-tab Excel deliverable. Your job with this skill is to operate it correctly: respect its authorization gate, drive its CLI, and read its output.

## Authorization comes first — non-negotiable

nigredo sends real packets at hosts (nmap SYN scans, directory fuzzing, nuclei templates), runs breach/credential lookups, and can optionally password-spray. **Only run it against systems the user has explicit written authorization to test**, and only within their rules of engagement.

- If the user hasn't made authorization clear for a live run, confirm it in one line before you launch anything that touches a target. A pentest engagement, an authorized campaign, or "these are my own systems" is enough; proceed on that.
- `scope.txt` (the authorization allowlist) is a safety net, **not** a substitute for that authorization. Never edit `scope.txt` to widen it past what the user is authorized for.
- Read-only, non-sending work — scaffolding input files, `--dry-run`, reading an existing report, adjudicating a finished run — needs no fresh confirmation.

## Where the tool lives

Every command runs from the repo root (the folder with `nigredo.sh`, `run.py`, and `prima_materia/`), **with the uv venv active**: `source nigredo-venv/bin/activate` first. `setup.sh` builds `nigredo-venv`, but the launcher runs through `uv run` with no project config, so it won't find the deps unless that venv is active — without it `./nigredo.sh` dies with `ModuleNotFoundError`. If you don't know where the repo is, ask the user or search for `nigredo.sh`. From the activated venv the raw form is `python run.py <subcommand>` / `python -m prima_materia <subcommand>`.

## The 90% path: one engagement, end to end

```bash
source nigredo-venv/bin/activate   # once per shell — the launcher runs via `uv run` and needs this venv active
./nigredo.sh init     # scaffold input files (writes targets.txt + config.json + recon_config.json)
#   -> edit targets.txt   (REQUIRED: IPs/CIDRs/hosts authorized to scan)
#   -> recon domains are asked for interactively when the run reaches that stage (not a file you pre-fill)
./nigredo.sh start    # menu → pick scope of work → enter recon domain(s) → runs unattended
# when it finishes:  open results/<engagement>/final_report.xlsx  (opens on a Contents cover page)
```

`targets.txt` is a **hard requirement** — nigredo refuses to start with an empty one (this is deliberate: it stops accidental recon-only runs that burn a day and API credits). An active target not covered by the scope allowlist halts the run with a `ScopeViolation` before any packet is sent.

Raw (from the activated venv): `python run.py engagement-init` then `python run.py engagement`.

## The three input files you control

| File | Role |
|---|---|
| `targets.txt` | active-scan scope: IPs, CIDRs, hostnames. **Required.** CIDRs auto-expanded. A hostname you put here **is** scanned. |
| `scope.txt` | authorization allowlist (CIDR / IP / host / `*.wild`); every active target is checked against it |
| `domains.txt` | recon apex domains — recon input **only**, never resolved into scan targets (the scope firewall) |

The firewall is by **source**, not IP-vs-hostname: recon domains never become scanned hosts on their own; only `targets.txt` feeds the scan engine.

**Which file is the allowlist depends on the command.** The interactive `start`/`engagement` path uses **`targets.txt` itself** as the authorization allowlist — so `engagement-init` scaffolds `targets.txt` but *not* a separate `scope.txt`, and you don't need one there. The config-driven **`run`** and **`campaign`** paths use **`scope.txt`** (the `cfg.scope_file` default), which must exist with your authorized ranges or the scan refuses to start — `init` won't create it, so write it yourself for those paths. The recon-domain firewall holds either way.

## Resume and recover — runs are resumable

Every tool writes a completion marker. If a run is interrupted (power cut, dropped link, Ctrl-C), **just run the same command again** — it continues where it stopped instead of re-spending on finished steps. Don't start over, and don't worry that re-running duplicates work or API spend.

To check whether a run finished / where it stopped, and to rebuild the workbook from disk even if the report step crashed:

```bash
python -m prima_materia.adjudicator --folder results/<engagement>   # add --audit-only for a verdict without rebuilding
```

It emits **CLEAN FINISH** or **UNFINISHED** (naming which engine stopped and how far it got). A report built from an unfinished run is flagged **PARTIAL**.

## Before the first run on a machine

Setup (venv + Python deps + per-tool install prompts + the nmap capability grant) and the privilege model matter for a first run. If tools are missing or the run hard-stops on a missing `cap_net_raw` capability, read `references/setup.md` — it has the installer steps, the exact `setcap` grant (re-apply after every nmap upgrade), and the API-key table.

## Check coverage before a run (many keys are optional)

nigredo wires a lot of API-keyed sources, and a missing key never errors — the tool just **silently skips that source**. The failure mode that bites operators is a *blank report tab* they can't explain. Pre-empt it: before a real run, confirm which sources will actually fire so a blank section reads as "no key set", not "tool broke".

- `--dry-run` prints the exact commands a run would issue (sends nothing) — the keyed tools that will be skipped show up here.
- The phase-1/2 **preflight** (`preflight.py`) reports which recon/email tools are ready vs. skipped for missing keys.
- Remember env vars win over `recon_config.json`, and subfinder's own key store is separate (`~/.config/subfinder/provider-config.yaml`). See `references/setup.md` for the full key ↔ tool table.

## Reference files — read the one that fits the task

Keep this body in context; pull a reference file only when the task needs it.

- **`references/commands.md`** — the full CLI surface (every subcommand + flags: `--dry-run`, `--no-prompt`, `--manual`, `--yes`), campaign mode for many clients, the single-tool `--manual` path, and the exact external command each wrapped tool runs (for manual testing / debugging a specific tool). Read this to run anything beyond `init`/`start`, or to reproduce/debug one tool's invocation.
- **`references/phases.md`** — the two-engine + scope-firewall architecture, the full run order (phase 0 scan → phase 1 recon → phase 2 email/breach → final enrichment), the single web-pool design, and the per-phase tool inventory. Read this to understand/explain what runs when, or why a step was skipped.
- **`references/setup.md`** — install (`setup.sh`), external-tool categories, the nmap `cap_net_raw` privilege model, and the full API-key table (every key is optional; a missing key just skips that source) plus subfinder's separate key store. Read this for first-run setup, missing-tool errors, or key/coverage questions.
- **`references/report.md`** — reading `final_report.xlsx` (the colour-coded tabs and what's on each), `scan_summary.xlsx`, the adjudicator verdict, and the "a run stopped or looks wrong" troubleshooting path. Read this to interpret the deliverable or diagnose a run.

Deep internals (code-level) live in the repo's own `docs/dev/` (`ARCHITECTURE.md`, `DATA_FLOW.md`, `MANIFEST.md`, `COMMANDS_REFERENCE.md`, `SETUP.md`) — point there for auditing or modifying the code rather than duplicating it here.
