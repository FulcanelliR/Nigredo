---
name: nigredo-content-discovery
description: >-
  Nigredo content discovery + 403 bypass: ffuf, feroxbuster, nomore403, and sns (IIS short-name).
  Use when running/tuning these fuzzing stages against the in-scope web pool.
---
# Nigredo content discovery
- **ffuf** — calibrated content discovery against the web pool (`ffuf_hits`). Fixed threads/`-rate`
  with NO adaptive backoff (unlike nuclei_network) — keep it modest on small / CDN-fronted / DB-heavy
  targets (an adaptive throttle for ffuf is a flagged future enhancement). Watch latency; pace per
  nigredo-pacing.
- **feroxbuster** — recursive content discovery; also surfaces `403` URLs.
- **nomore403** — 403-bypass testing, fed the 403 URLs from feroxbuster. Nothing to do if there are no
  403s.
- **sns** — IIS short-name (8.3) enumeration on resolved web URLs.
All require a non-empty in-scope web pool (nigredo-web-probe); they skip otherwise.
