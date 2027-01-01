---
name: nigredo-pacing
description: >-
  Pace Nigredo active scans so they don't DoS or false-zero a target: the nuclei_network throttled
  retry, latency-as-congestion-signal, workload-shaped rate, FunnelWeb self-pacing, and the VPN
  raw-scan trap. Use when tuning scan rate or diagnosing a 0-findings / stalled scan.
---
# Nigredo pacing
- **nuclei_network** defaults to a dedicated `-rl 50` (NOT the web pass's 150) with a **throttled retry**: on flood signals in stderr (connection refused/reset, i/o timeout, context deadline) it halves the rate and re-runs, down to a floor of 10. Knobs: `nuclei_network_rate_limit` (50), `nuclei_network_rate_floor` (10).
- **Why:** a flat 150 floods a small / DB-heavy target during the ~463-template tcp+javascript pass; the javascript service templates then get starved into a **false zero** (box-proven: 150→0, 50→15 incl. redis+mongo unauth). A silent flood (target saturates, nuclei emits no error) isn't visible subprocess-side, so the conservative default is the primary defense.
- **Latency is the early signal** — p95 inflates BEFORE any error (full-lab WordPress origin: p95 1.3s→14s as concurrency 2→40 while throughput flatlined ~3 req/s; the static droplet took ~400 req/s flat). So: start low, watch p95 vs baseline, scale up only while green, back off multiplicatively on inflation/429. No universal rate — it's workload-shaped.
- **Always check the returncode/stderr** of an external scanner — a flag error or starved run must never be read as a clean "0 findings" (the `-json`→`-jsonl` lesson: a removed flag made nuclei exit in 0.076s, silently "0").
- **FunnelWeb self-paces** (default `--rate-limit 0.3`s/worker + advanced backoff) — trust it, don't clamp.
- **VPN / raw-restricted nets:** nmap's `-sS` SYN sweep STALLS (raw packets don't traverse the tunnel) while all normal TCP/HTTPS stays fine — symptom is a hang at "Starting Nmap," not an API loop. Use `-sT` (connect) or run passive-only and validate active separately on the lab.
