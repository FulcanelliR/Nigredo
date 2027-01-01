# Nigredo skillset (for an AI harness driving a campaign/scan)

Skills a harness loads to run a Nigredo engagement and to work the exploitation
side of it. Each skill is a folder, `docs/skills/<name>/`, holding a `SKILL.md`
(YAML frontmatter plus body) and any reference files it needs. The nigredo-*
runbooks first draft off the stage registry (code-truth); their operational
details (timings, presets, gotchas) are tuned against live runs.

## nigredo-* : the recon engine (load the one that fits)
- Orchestration & output: `nigredo-run`, `nigredo-campaign`, `nigredo-report`, `nigredo-interpret`, `nigredo-remediation`.
- Scope & cost safety: `nigredo-scope-safety`, `nigredo-keys`, `nigredo-credits`, `nigredo-pacing`, `nigredo-practice-targets`.
- Recon & scan stages: `nigredo-subdomains`, `nigredo-dns-mail`, `nigredo-origin`,
  `nigredo-portscan`, `nigredo-web-probe`, `nigredo-content-discovery`, `nigredo-wordlist`, `nigredo-crawl`,
  `nigredo-tls-ssh`, `nigredo-nuclei`, `nigredo-cve`, `nigredo-api-surface`, `nigredo-github`,
  `nigredo-breach`, `nigredo-email-enum`, `nigredo-file-enum`, `nigredo-oracle`, `nigredo-vitriol`.

## offensive-* : exploitation technique guides
Technique references for the exploitation side: web (xss, sqli, ssti, ssrf, xxe,
idor, jwt, oauth, rce, file-upload, deserialization, graphql, request-smuggling,
and more), binary/pwn and exploit-dev, crypto, OSINT, CI/CD and supply chain,
and human-vector work, plus `webget`. Most of the offensive-* guides are adapted
from Claude-Red (https://github.com/SnailSploit/claude-red) under the MIT License;
the ones original to this project (`offensive-blind-sqli-sinks`,
`offensive-blind-xss-exfil`, `offensive-php-mail-rce`, `offensive-render-ssrf`,
`offensive-ssrf`, `offensive-sqli`, `webget`) are grouped in `THIRD_PARTY_LICENSES`
at the repo root, which also notes the skills we modified (`offensive-ai-security`
is defanged of live payloads). We complement the Claude-Red set and swap in our
own as we build them out.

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
