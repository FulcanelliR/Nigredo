---
name: nigredo-content-discovery
description: >-
  Nigredo content discovery + 403 bypass: ffuf, feroxbuster, nomore403, and sns (IIS short-name).
  Use when running/tuning these fuzzing stages against the in-scope web pool.
---
# Nigredo content discovery
Runtime = **wordlist × extensions × recursion × (1 / rate)**. Mis-tune any factor and feroxbuster grinds.
**Time-limit trap (the part people miss):** feroxbuster's `--time-limit` = "total run time of all scans"
only WITHIN one invocation, and nigredo runs feroxbuster **once per target per pass** (`tools.py` loop) —
so `feroxbuster_time_limit` caps each pass, NOT the stage. The real stage wall is
`feroxbuster_client_time_budget` (tools.py:753) and it **ships empty = DISABLED** — turn it on (e.g. 20m).
`feroxbuster_stuck_timeout` (10m) only kills a host with NO new requests, not steady grinding. The clean
alternative is feroxbuster's native `--parallel <N>` + stdin (one process → `--time-limit` is a true global
wall). Until then, **depth is the real bound** — depth 1 makes each pass a single-dir sweep that can't run away.

- **ffuf** — calibrated (`-ac`) breadth discovery at the ROOT level, no recursion; produces `ffuf_hits`.
  Fixed threads/`-rate`, no adaptive backoff — pace per nigredo-pacing.
- **feroxbuster** — recursive DEPTH discovery; also surfaces `403` URLs. This is the usual time-sink.
  Its defaults are tuned for a fragile external estate and are self-sabotage on a small/owned target.
  **Tune to the target (two profiles):**
  - *Owned / robust (the droplet):* `feroxbuster_rate_mode=auto_tune_uncapped` (emit `--auto-tune` only,
    NO `--rate-limit` — feroxbuster ≥2.13.1/2.14.0 ramps + backs off itself; a `--rate-limit` is a HARD
    cap that only drops, never climbs), `threads≈40 scan_limit≈3`, `depth=2`, medium wordlist,
    `dont_filter=False` (let auto-filter kill wildcard dirs so recursion doesn't chase soft-404s),
    extensions from httpx tech-detect (`ext_select`); unknown host → `php` only (never the fixed 8, never
    `html`/`txt` as `-x`); add `--extract-links` so recursion follows real links.
  - *External / fragile (client prod):* `auto_tune_capped` + `rate_limit≈25`, `threads=10 scan_limit=1`,
    `depth=1`, small/medium wordlist, 2-3 tech-derived extensions.
  - **Math to respect:** raft-medium-words ≈ 56k lines × (1 + N extensions) requests PER directory, then
    ×recursion. 56k×9 ≈ 507k reqs/dir at `-rl 20`×`scan-limit 2` ≈ 3.5 h/dir — hence depth=3 + 8 exts +
    rate 20 = the 30-min wall on a 2-URL app. Use a request-budget preflight + a finding-saturation stop
    (kill a pass after N requests with no NEW directory) rather than wall-clock.
  - **ffuf↔feroxbuster handoff:** ffuf finds the doors (breadth, flat), feroxbuster walks the open ones
    (depth, link-guided). Seed feroxbuster with ffuf's dir-hits ONLY, not the roots again (the roots-merge
    is a redundant double-scan — a flagged fix). Full detail: the FEROXBUSTER-LOGIC-FIX spec.
- **nomore403** — 403-bypass testing, fed the 403 URLs from feroxbuster. Nothing to do if there are no 403s.
- **sns** — IIS short-name (8.3) enumeration on resolved web URLs.
All require a non-empty in-scope web pool (nigredo-web-probe); they skip otherwise.
