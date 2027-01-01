---
name: nigredo-tls-ssh
description: >-
  Nigredo transport-layer audits: testssl.sh (TLS) and ssh-audit (SSH algorithms). Use when running
  these phase-0 stages or their endpoints come up empty.
---
# Nigredo TLS / SSH audits
- **testssl** — `testssl.sh` TLS audit over the in-scope TLS endpoints (from WebGet/nmap). Config may
  point at the binary as `testssl.sh` (not `testssl`); if the binary name mismatches the config, the
  stage skips ("no tls endpoints"/"missing binary").
- **ssh-audit** — SSH algorithm/config audit over SSH endpoints classified by nmap (`requires nmap_results`).
Both skip cleanly when no matching in-scope endpoints exist.
