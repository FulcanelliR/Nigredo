---
name: offensive-render-ssrf
description: "SSRF through headless-browser rendering services — screenshot / PDF / 'what the crawler sees' / link-unfurl / URL-to-PDF / website-thumbnailer / SEO-preview features that fetch a user-supplied URL with a REAL browser (Puppeteer/Playwright/Chromium, wkhtmltopdf) and return a report (title, visible text, screenshot, PDF). Use whenever a target renders your URL and hands back a rendered artifact — the render IS your read channel, so it's semi-blind-to-full-read SSRF with no OOB listener needed. Covers renderer triage (schemes, JS on/off, redirect following, viewport vs full-page, header control), the Chromium net::ERR error oracle for internal host/port scanning, Host-header trust bypass via localhost / 127.0.0.1 / *.localhost, reading below-the-fold via Text Fragments (#:~:text=), innerText attribute-stripping limits, and HTML/resource injection into file://-origin PDF templates. Reach for this on CTF and authorized bug-bounty SSRF where the app screenshots or PDFs a link — even if the user just says 'it takes a URL and screenshots it' or 'it makes a PDF of my page'."
---

# SKILL: SSRF via headless-browser rendering services (screenshot / PDF / preview)

> Original — distilled from authorized engagement + CTF work (not from the forked checklist).
> DRAFT: complete enough to drive a test; see "Draft gaps" at the end for what to flesh out.

## When this applies

Authorized testing and CTF only. The giveaway: **a feature renders a URL you control with a real headless
browser and returns a *report*** — page title, extracted "visible text", a **screenshot**, and/or a **PDF**.
Common dressings: PageSpeed/SEO/"what Googlebot sees" previews, link unfurling, URL-to-PDF, website
thumbnailers, visual/uptime monitors.

Decisive property: **the rendered output IS your read channel.** Whatever the browser renders at the target
comes back as text/screenshot/PDF, so you usually need no out-of-band listener — treat it as
semi-blind-to-full-read SSRF.

## 1. Triage the renderer first (cheap; decides every later branch)

| Question | How to test | Why it matters |
|---|---|---|
| Allowed schemes? | submit `file:///etc/hostname`, `gopher://`, `dict://` | `file://` read = instant local-file win; usually restricted to http/https |
| Does it execute JS? | host a page whose inline `<script>` **synchronously** sets `document.title`/body; see if the capture reflects it | crawlers are frequently **JS-disabled** — if so, all `fetch()`/CORS/`file://`-via-JS tricks are dead |
| Reflected-input escaping? | set page `<title>`/body to `<u>x</u>`; inspect report HTML **and** PDF text | unescaped → HTML/PDF injection (§5). Chromium `innerText` strips body tags before capture |
| Redirects followed? | 302 your URL onward; read the "final URL" field | chain to hosts/schemes the front-end validator rejected |
| Viewport vs full-page? | check screenshot pixel height (`1440x1000` ⇒ viewport-clipped) | governs the below-the-fold trick (§4) |
| Can it set request headers? | — | Chromium top-level nav can't add headers ⇒ header-gated metadata (IMDSv2, GCP, Azure) is **unreachable** this way |

Get a controllable target page with **webhook.site** (custom response: `PUT /token/{uuid}` with
`default_content` + `default_content_type: text/html`) or any raw-HTML host; the page `<title>` controls the
report's "title" field.

## 2. Map the internal network with the Chromium error oracle

On navigation failure the report usually surfaces Chromium's exact error — a precise, non-fuzzing host/port
scanner:

| Observation | Meaning |
|---|---|
| `net::ERR_NAME_NOT_RESOLVED` | hostname / docker-compose service doesn't exist |
| `net::ERR_CONNECTION_REFUSED` | host up, **port closed** |
| rendered text / real HTTP status | **open HTTP service** |
| `ERR_EMPTY_RESPONSE` / `ERR_INVALID_HTTP_RESPONSE` | **open non-HTTP** port (DB/cache speaking another protocol) |
| long render time → fail/timeout | **filtered** (e.g. a metadata IP with no route) |

Separates "wrong service name" from "wrong port". Sweep `127.0.0.1:<port>` and compose names
(`http://elasticsearch:9200/`, `http://db/`, `http://backend:3000/`). Space requests if `/analyze` is
rate-limited; drive it from a background loop that backs off on HTTP 429.

## 3. Host-header trust bypass — reachable ONLY through SSRF

Apps commonly grant trust from `Host`/`req.hostname` or the *absence* of proxy headers (a dev/admin
backdoor): a request with `Host: localhost` is silently treated as an **admin session**. Externally you
can't exercise it — the reverse proxy owns the public vhost and strips `X-Forwarded-*`. But the **loopback
request the renderer makes carries whatever Host is in the URL you submit**:

```
http://localhost/dashboard     # Host: localhost  → may be privileged!
http://127.0.0.1/dashboard     # Host: 127.0.0.1  → different code path
```

**Always test `localhost` and `127.0.0.1` separately** — different Host strings, routinely handled
differently. To hit loopback while controlling the Host string, exploit that **browsers resolve
`*.localhost` to 127.0.0.1**: `http://anything.localhost/` connects to loopback with
`Host: anything.localhost`. Once "authenticated" this way, drive any internal/admin page through the SSRF
and read it back.

## 4. Reading output the renderer won't hand you

- **Below-the-fold content (viewport-clipped screenshots):** scroll the target region into the captured
  viewport **without JS** using Chromium **Text Fragments** — `http://host/page#:~:text=<visible%20words>`
  scrolls the match to the top on load (no element `id` required). Also try plain `#id` anchors. Defeats the
  classic "secret is in the screenshot but below 1000px".
- **`innerText` strips attributes:** visible-text/screenshot/PDF never expose `href`/`src`, so
  token-protected artifact URLs (`/screenshots/<rand>.png`, `/reports/<rand>/report.pdf`) stay invisible.
  Before giving up on a token: test directory listing, a JSON detail endpoint that leaks it, and whether the
  token is a **derivable hash** of known fields (reverse it from *your own* objects where you know both).
- **Framing is usually blocked:** cropping the admin page via `<iframe>`/`<object>` is typically killed by
  `X-Frame-Options`/CSP `frame-ancestors 'self'`. Don't rely on it.
- **Artifacts are often served unauthenticated** once you hold the URL — pair any token leak with the blob
  endpoint.

## 5. HTML / content injection into the generated PDF

If §1 shows reflected input is **unescaped** and the PDF is produced by rendering an HTML template
(frequently from a `file://` origin), inject resource tags via the controllable field (page `<title>` is the
usual sink): `<iframe src="file:///flag">`, `<img src="file:///...">`. A `file://`-origin render reads local
files same-origin and bakes them into the PDF. If the template escapes output, or the body arrives as
tag-stripped `innerText`, this branch is dead — confirm with a benign marker (`<u>`/`<b>`) before investing.

## Remediation

- Run the headless browser behind an **egress proxy** that blocks loopback, link-local (`169.254/16`), and
  RFC1918; lock down schemes; disable JS if only static preview is needed.
- **Never key trust on `Host`/`req.hostname` or missing proxy headers**; normalize
  `localhost`/`127.0.0.1`/`*.localhost` to the same (untrusted) identity.
- Gate screenshot/PDF artifacts behind authorization, not just unguessable tokens; render report templates
  from a non-`file://` origin and HTML-escape every reflected field.

## Draft gaps (to flesh out next)
- A ready `scripts/` driver: submit-URL → poll-report → parse net::ERR oracle → emit a host:port map.
- wkhtmltopdf-specific quirks (older WebKit, `--enable-local-file-access`), and Prince/WeasyPrint behavior.
- `gopher://` / `dict://` escalation when the renderer allows non-http schemes (Redis/SMTP via gopher).
- Detection/blue-team section (egress-proxy deny logs, loopback-from-renderer alerts).
- Worked CTF example end-to-end (the one this was distilled from), sanitized.
