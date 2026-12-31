---
name: nigredo-breach
description: >-
  Nigredo breach/credential stages — PartyOn (DeHashed stage-1 / full+spray stage-2 via a FireProx relay)
  and Snov enrichment. Use when running/validating partyon or snov, or reading the breach sheet.
---
# Nigredo breach / credentials
**PartyOn** (`prima_materia/partyon.py` wraps the standalone `PartyOn.py`):
- `spray=False` — **stage 1**, DeHashed-only breach lookup (stdin `y\nno\n`); ledger-charges dehashed 1.
- `spray=True` — **stage 2**, full enumeration + password spray (stdin `y\n\n`); passes `--url <relay>`.
- **`--url` is a proxy** — a FireProx-style forwarding relay with the target embedded; PartyOn POSTs to
  `{spray_url}/common/oauth2/token` (rotates source IP, evades lockout/geo). It is NOT a bug to "rename."
- The ONLY placeholder string is the Microsoft AADSTS error-dict `someone@example.com` (benign) — not a
  leaked credential; don't flag it.
**Snov** (SnovFall) — email finder/verifier enrichment (needs `SNOV_CLIENT_ID`/`SECRET`).
Spraying is an active, authorized-only action — stage 2 only against sanctioned targets, paced.
