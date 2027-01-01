---
name: nigredo-keys
description: >-
  Which Nigredo stage needs which API key, the env-var names, and where keys live. Use when setting
  up keys for a run, diagnosing a skipped stage, or deciding what a run will exercise vs skip.
---
# Nigredo keys map
Keys come from `recon_config.json` or env overrides (env wins); interview prompts for them. ENV/CONFIG only — never hardcoded. (GSAW_* aliases were removed — use the canonical names.)

| Stage / use | Env var(s) | Notes |
|---|---|---|
| search seam (salt, mercurius, subdomains-dork, web search) | `SERPAPI_KEY` (primary) | seam leads serpapi |
| seam alternates | `SERPER_API_KEY` `EXA_API_KEY` `PARALLEL_API_KEY` `FIRECRAWL_API_KEY` `TINYFISH_API_KEY` `SEARXNG_URL` | serper/firecrawl/tinyfish = harvest-grade; exa/parallel = semantic |
| origin (historical-A) | `SECURITYTRAILS_API_KEY` | 1 credit; 50/mo free |
| origin corroborator | `VIRUSTOTAL_API_KEY` | free passive-DNS |
| favicon / origin enrich | `SHODAN_API_KEY` | InternetDB path is keyless |
| buckets | `GRAYHAT_API_KEY` (+ `grayhat_tier`) | GrayHatWarfare |
| partyon (breach) | `DEHASHED_API_KEY` | DeHashed |
| snov | `SNOV_CLIENT_ID` `SNOV_CLIENT_SECRET` | |
| trufflehog / gitleaks | `GITHUB_TOKEN` (+ a github_org) | else they no-op |

A stage with no key/tool **skips gracefully** (preflight prints `[SKIP] <stage> (missing creds/binaries: …)`). `serpapi` lives in the box's `recon_config.json`; the session seam/ST keys were stashed in a scratchpad env file. Validate a key the cheap way (ST `/ping`, SerpApi `/account`, a provider's documented first query) before a full run.
