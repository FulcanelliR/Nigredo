---
name: nigredo-campaign
description: >-
  Run several Nigredo client engagements in parallel with per-client credit metering. Use for a
  multi-client campaign, scaffolding results/<client>/targets.txt, or managing/cancelling campaign runs.
---
# Nigredo campaign mode
`python -m prima_materia campaign <action>` (subcommands take `-r/--recon-config`):
- `init [clients...]` — scaffold `results/<client>/targets.txt` per client (prompts if omitted).
- `configure` — set per-client scope/keys/caps.
- `run` — run each client's full flow (phase-0 + recon) in parallel. Each client meters its **own** `.api_credits.json` (NO shared ledger by default — per-client caps apply, default ~100/API).
- `status` — progress per client. `cancel [--graceful]` — graceful = SIGTERM so a client finalizes (partial report) instead of a hard kill. `skip` — skip a stuck client.
Scope safety is per-client (each `targets.txt` must be owned/authorized; passive domains in each client's `domains.txt`). A campaign run does the FULL flow (`--with-scan` equivalent), so the same pacing/scope rules as nigredo-run apply per client.
