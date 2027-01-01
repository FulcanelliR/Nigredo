---
name: nigredo-interpret
description: >-
  Read and interpret a finished Nigredo final_report.xlsx (or a standalone tool's workbook): what
  each sheet means, how to triage findings, and how to tell a real finding from benign noise or a
  test fixture. Use when asked to review, summarize, or make sense of a Nigredo/LinkThief/GSAW/
  FunnelWeb workbook or recon output at the end of a run.
---

# Interpret a Nigredo workbook

`final_report.xlsx` consolidates every stage that produced data; stages with no key/tool are simply
absent. It also embeds the raw log/data files into the archive (unzip the .xlsx to recover them).
On a graceful stop you get `final_report.partial.xlsx` instead.

## Sheets (typical)
- **At a Glance / Summary** — counts per section + run metadata. Start here.
- **LinkedIn emails (mercurius/LinkThief)** — people → constructed emails, with a category per row:
  `clean` (name parsed, email built), `review` (title/slug mismatch — verify by opening the
  profile), `credential` (certs like CISSP stripped before email-gen), `obfuscated` (single-letter
  surname; `azoth` name-recovery adds ranked UNVERIFIED surname candidates — judge plausibility,
  never auto-send). Identity comes from the result TITLE, not the slug.
- **Documents / secrets (salt/GSAW + FunnelWeb)** — files found + a content scan (pdf/docx/xlsx/
  pptx; legacy binary office is unsupported). Each hit has a category (aws_access_key, unc_path,
  internal_url, jwt, private_key, …).
- **Network / auth-surface (nuclei_network)** — service exposures (redis/mongo/pg), severities.
- **Origin** — candidate origin IPs behind a CDN (from SecurityTrails historical-A + Wayback +
  crt.sh), DISCOVERED-NOT-SCANNED; a non-CDN historical IP is a likely Cloudflare-bypass origin.
- **Web/tech, TLS, API (apispec/graphql/apiroute/apiproto), WAF/CDN, subdomains, DKIM, buckets,
  breach (partyon)** — as present.

## Triage judgement (don't cry wolf, don't dismiss)
- **Benign false positives:** a `window.__cfBeacon.token` in Cloudflare's own `beacon.min.js` is
  CF's public analytics token, not a leak; a public contact email is expected noise.
- **Pattern vs reality:** an `sk_live_…` hit in a *pentest-runbook blog post*, too short to be a
  real Stripe key, is demo content — flag it but say so; a *real-length* one would be critical.
- **Vendored libs:** a "critical" JS CVE (e.g. Swiper prototype-pollution) is often inside a
  plugin's bundled copy (`wp-content/plugins/elementor/.../swiper/v8/…`) — you can't hand-edit it;
  it's fixed by updating the plugin, and only loads on pages that use the widget.
- **Local path ≠ live URL:** a tool saves harvested scripts under `<domain>/js/<hash>.js` locally;
  that path 404s on the live site by design.
- **Test fixtures:** a planted PDF whose UNC path contains `\f`/`\t` becomes a form-feed in the
  text layer (unrecoverable → mis-categorized); a pptx secret in an XML comment isn't slide text →
  0 chars. These are fixture bugs, not scanner bugs — verify the extractor on clean input before
  blaming it.

Lead the summary with the highest-severity *real* findings, say explicitly what was skipped
(missing key/tool) so "nothing found" isn't mistaken for "clean", and keep client PII out of
anything that leaves the machine.
