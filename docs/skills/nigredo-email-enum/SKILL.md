---
name: nigredo-email-enum
description: >-
  Nigredo people/email enumeration — mercurius (SerpApi LinkedIn harvest → email permutation) and the
  LinkThief standalone (+ dossier, + azoth name recovery). Use when running/validating email-enum or
  reading the LinkedIn-emails sheet.
---
# Nigredo email enumeration
- **mercurius** — harvests LinkedIn `/in/` profiles via the search seam (serpapi/serper best), parses
  name from the result **TITLE** (not the slug), then builds emails from the org's pattern. `--max-results`
  is UNCAPPED, so the SerpApi credit cap bounds the spend (nigredo-credits).
- **Row categories:** `clean` (name parsed, email built), `review` (title/slug mismatch — open the
  profile to confirm), `credential` (certs like CISSP/PMP stripped before email-gen), `obfuscated`
  (single-letter surname → **azoth** name-recovery adds RANKED, UNVERIFIED surname candidates). Judge
  plausibility; **never auto-send** to a generated address.
- **LinkThief** (standalone, shells the same oracle seam) — the richer harvester. `--dossier` adds, for
  high-rank titles (C-level/VP/Director), profile pictures + light OSINT. Suites: ~73 tests.
Shares `oracle.py` + `azoth.py` (name recovery, formerly name_recover) byte-identical with Nigredo/GSAW.
This is people-data — keep it off external services; PII stays on the box.
