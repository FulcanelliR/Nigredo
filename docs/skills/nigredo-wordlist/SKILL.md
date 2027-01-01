---
name: nigredo-wordlist
description: >-
  Nigredo cross-signal wordlist / candidate-generation engine (candidate_gen): mine the crawl and
  params, rank per host, and feed ffuf/feroxbuster with targeted candidates. Use when enabling or
  tuning the engine. DEFAULT-OFF.
---
# Nigredo wordlist engine (candidate generation)

A layer on top of content discovery, not a standalone stage. It turns what the crawl already saw into
a ranked, per-host candidate list and feeds that into the active fuzzers. Code: `prima_materia/germination.py`.
OFF unless you enable it, so a stock run is unchanged.

## What it does
- Mines path candidates from katana/gau crawl URLs and FunnelWeb JS endpoints, and query-parameter
  names from the same, grouped per host (`mine_crawl_paths`, `mine_params`).
- Fuses them per host into a ranked pool (`build_pool`), tagging candidates whose leading path segment
  or extension matches that host's detected tech stack.
- Optional live-feedback loop: observe what the fuzzers hit, generate neighbors, re-validate.
- Feeds the ranked list into ffuf, then feroxbuster (see nigredo-content-discovery).

## Enable (all opt-in; default OFF)
- `candidate_gen_enabled` — master switch (default `false`); nothing below runs unless this is on.
- `candidate_crawl_mining_enabled` — mine crawl paths.
- `candidate_params_enabled` — mine query-parameter names.
- `candidate_feedback_enabled` — the observe/generate/validate loop.
- `candidate_feed_ffuf`, `candidate_feed_ferox` — feed the generated list into each fuzzer.

## Inputs / prerequisites
- Needs crawl output: run katana and/or gau first (nigredo-crawl) over a non-empty in-scope web pool
  (nigredo-web-probe). With no crawl output for a host, the engine no-ops for that host.
- FunnelWeb JS endpoints, when present, add both path and param candidates.

## Knobs
- `candidate_per_host_cap` (2000), `candidate_per_hit_cap` (50) — hard ceilings on how much is generated.
  These bound request volume and cost; keep them modest on CDN-fronted or rate-limited targets.
- `candidate_ranker` ("deterministic") with weights: `candidate_rank_w_src` (source trust),
  `candidate_rank_w_freq` (how often seen), `candidate_rank_w_tech` (tech-stack match),
  `candidate_rank_w_obs` (observed), `candidate_rank_w_hit` (confirmed live hit, weighted highest).
  Raise a weight to pull that signal toward the top of the list.
- `candidate_soft404_probes` (3), `candidate_soft404_strategies` (4) — the soft-404 guard: a host that
  answers 200 to junk is detected so the feedback loop does not flood it with useless candidates.
- `candidate_min_source_trust` (0.0) — drop candidates whose source trust is below this floor.

## Scope / safety
- The crawl miners are first-party + scope-gated (`_host_allowed`): an off-scope third-party host (a CDN,
  someone else's domain) that appears in the crawl output is DROPPED, never mined into the wordlist.
- The live-probe path uses a stricter gate (`_probe_host_allowed`): it probes only hosts the scope admits.
- Because it feeds the active fuzzers, the engine sits in Phase 0 (Calcination) and its generated volume
  is active traffic to the client, bounded by the caps above. Pace per nigredo-pacing.

## Gotchas
- Default-off: if `candidate_gen_enabled` is not set, the engine is inert and the run behaves like stock
  Nigredo. Confirm the flag is on before expecting candidates.
- No crawl, no candidates: it generates only from what was observed, so a thin crawl yields a thin list.
- The caps are a safety feature, not a number to raise blindly: they are what stops the engine from
  ballooning request count on a large or recursive target.
