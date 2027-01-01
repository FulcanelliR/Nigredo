---
name: nigredo-crawl
description: >-
  Nigredo deep web crawl — FunnelWeb, a headless-Chromium DOM crawler that harvests JS and scans for
  php/cloud/secret exposures. Use when running/validating FunnelWeb or reading its workbook.
---
# Nigredo crawl (FunnelWeb)
Standalone headless-Chromium (patchright) crawler Nigredo shells out to. Renders the DOM (catches
JS-injected content a static fetch misses), harvests scripts, and scans for secrets / cloud refs / PHP
exposures. Output = its own At-a-Glance + Raw-Data workbook (folds into the final report).

**Flags:** `--workers 10`, `--rate-limit 0.3` (per-worker DELAY in **seconds**, float for sub-second) +
advanced backoff built in. **It self-paces — don't clamp it** (box-proven polite on a 500+ page WordPress
crawl at 0.3s). Default headless; `--no-headless` to watch.

**Triage its findings** (nigredo-interpret): a `window.__cfBeacon.token` in Cloudflare's own
`beacon.min.js` is benign CF analytics; a "critical" JS CVE (e.g. Swiper prototype-pollution) is usually
in a plugin's **vendored** copy (`wp-content/plugins/elementor/.../swiper/v8/…`) — fixed by updating the
plugin, loads only on pages using that widget; a saved script at `<domain>/js/<hash>.js` is a LOCAL path
that 404s live by design; an `sk_live_` too short to be a real Stripe key in a blog post is demo content.
