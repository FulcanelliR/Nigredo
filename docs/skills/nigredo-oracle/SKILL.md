---
name: nigredo-oracle
description: >-
  The shared Nigredo search seam (oracle.py, formerly search_providers.py): 10 providers behind one
  interface with auto-select + fallback, operator translation, and the live-validate pattern. Use when
  configuring/choosing a search provider, adding one, or debugging why a provider returns nothing.
---
# Nigredo oracle (search seam)
`oracle.py` is byte-identical across LinkThief / GSAW / Nigredo. API (post alchemical rename):
`divine(query, cfg, max_results, provider=…)`, `OracleConfig` (keys + `order`), `active_oracle(cfg)`,
`DEFAULT_ORACLES`, `_ORACLES` registry, `divine_translate(query)`.

**Providers (10):** serpapi (primary), serper, tavily, brave, exa, parallel, firecrawl, tinyfish,
duckduckgo (keyless, html.duckduckgo.com scraper + ad-link filter; needs `beautifulsoup4`), searxng
(needs an instance URL). Auto-selects by whichever key is set, in preference order, with fallback.

**Operators:** serpapi/serper/firecrawl honor Google `site:`/`filetype:` natively. The operator-less
ones (tavily/exa/tinyfish/parallel) go through `divine_translate`: `site:` → registrable-domain
`include_domains`, other operators → plain terms, and exact-match **quotes are stripped** (a quoted
business name narrows a neural engine — bumped exa recall). Tavily rejects a bare `site:` → 400, so
it falls back to the domain label.

**Fit (measured):** serpapi / serper / firecrawl / tinyfish = keyword/dork **harvest** engines (10/10
LinkedIn /in/ on a dork). exa / parallel = **semantic/research** (few-to-0 /in/ on a literal dork; exa
wants intent phrasing). Pick harvest engines for LinkedIn/doc enumeration; semantic for discovery.

**Live-validate pattern (do this before trusting a new provider):** one raw call first to catch a
free-tier contract quirk (e.g. serper free tier 400s on `num>10` → must page with `num<=10` + `page`;
tinyfish ~10/call no count param; exa/firecrawl bill per call), THEN run end-to-end through a tool.
Keys env/config only; never in code or a bundle.
