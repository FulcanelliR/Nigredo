---
name: nigredo-vitriol
description: >-
  Vitriol — the Nigredo-family GHDB (Google Hacking Database) dork runner. Use when running Vitriol or
  reading its categorized dork findings.
---
# Vitriol (GHDB dork runner)
Standalone tool (shares `oracle.py` + `azoth.py` with Nigredo) that runs Google-Hacking-Database dorks
through the search seam against a target domain, returning categorized exposures (exposed configs,
directory listings, login panels, sensitive filetypes, …). Suite: ~10 tests. Pick a harvest-grade oracle
provider (serpapi/serper/firecrawl/tinyfish — exa/parallel are semantic and weaker on literal dorks; see
nigredo-oracle), and mind the provider credit caps (nigredo-credits). Passive search queries — no traffic
to the target. Triage hits for demo/benign vs real (nigredo-interpret).
