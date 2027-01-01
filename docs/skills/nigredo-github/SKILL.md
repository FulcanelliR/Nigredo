---
name: nigredo-github
description: >-
  Nigredo source-secret scanning — trufflehog + gitleaks over an org's public repos. Use when running
  these stages or reading the git-secrets findings.
---
# Nigredo GitHub secret scanning
- **trufflehog** + **gitleaks** scan the configured GitHub org's repositories for committed secrets
  (keys, tokens, credentials). Need a `GITHUB_TOKEN` (+ an org/target configured) or they **no-op**.
- Prefer trufflehog's **verified** hits (it live-validates many secret types) — unverified = triage like
  any pattern match (nigredo-interpret: demo/expired vs live). A known hermetic-suite artifact here is
  `test_github_secret_provenance` (ordering-sensitive; passes in isolation — not a regression).
