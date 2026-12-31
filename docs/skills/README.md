# Nigredo skillset (for an AI harness driving a campaign/scan)

Portable runbooks a harness loads to launch and report on a Nigredo engagement.
They are written as plain structured Markdown (content), not in any one harness's
skill-file format: wrap them with your harness's own frontmatter/loader as needed
(your harness's own format is yours to apply). First draft off the stage
registry (code-truth); the operational details (timings, presets, gotchas) are
tuned against live runs.

Runbooks (one per task or stage; load the one that fits):
- Orchestration & output: `nigredo-run`, `nigredo-campaign`, `nigredo-report`, `nigredo-interpret`, `nigredo-remediation`.
- Scope & cost safety: `nigredo-scope-safety`, `nigredo-keys`, `nigredo-credits`, `nigredo-pacing`.
- Recon & scan stages: `nigredo-subdomains`, `nigredo-dns-mail`, `nigredo-origin`,
  `nigredo-portscan`, `nigredo-web-probe`, `nigredo-content-discovery`, `nigredo-wordlist`, `nigredo-crawl`,
  `nigredo-tls-ssh`, `nigredo-nuclei`, `nigredo-cve`, `nigredo-api-surface`, `nigredo-github`,
  `nigredo-breach`, `nigredo-email-enum`, `nigredo-file-enum`, `nigredo-oracle`, `nigredo-vitriol`.

Design anchors these rely on:
- The opus display labels (see `prima_materia/opus.py`): Phase 0 = Calcination
  (active scan), Phase 1 = Dissolution (passive discovery), Phase 2 = Conjunction
  (email/people), final = Coagulation (enrichment). Internal engine keys are
  unchanged.
- Cost safety = Regimen Ignis: per-tool budget caps are the hard ceiling, and
  `over_cap_policy` (decline default / approve / prompt-timeout-to-decline)
  governs the ceiling. The harness NEVER approves its own spend.
- The digest = the Quintessence: `run_summary.json`, the registry-driven
  machine-readable summary the harness relays.
- Residue/errors = Caput Mortuum: the aggregated error log + per-tool `*_errors.txt`.
