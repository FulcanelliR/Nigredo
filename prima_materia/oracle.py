#!/usr/bin/env python3
"""Shared oracle seam: fan a query to the first available search provider."""
from __future__ import annotations

import os
import random
import re
import time

try:
    import requests
except Exception:  # pragma: no cover - only needed for live calls
    requests = None
try:
    from bs4 import BeautifulSoup
except Exception:
    BeautifulSoup = None

DEFAULT_ORACLES = ("serpapi", "serper", "tavily", "brave", "exa", "parallel",
                 "firecrawl", "tinyfish", "duckduckgo", "searxng")


def _env(*names: str) -> str:
    for n in names:
        v = os.environ.get(n, "")
        if v:
            return v
    return ""


class OracleConfig:
    """Which providers are usable and in what order. Keys default from the env."""

    def __init__(self, serpapi_key="", tavily_key="", brave_key="", searxng_url="",
                 serper_key="", exa_key="", parallel_key="", firecrawl_key="",
                 tinyfish_key="", proxy="", order=None):
        self.serpapi_key = serpapi_key or _env("SERPAPI_KEY")
        self.tavily_key = tavily_key or _env("TAVILY_API_KEY")
        self.brave_key = brave_key or _env("BRAVE_API_KEY")
        self.searxng_url = searxng_url or _env("SEARXNG_URL")
        self.serper_key = serper_key or _env("SERPER_API_KEY")
        self.exa_key = exa_key or _env("EXA_API_KEY")
        self.parallel_key = parallel_key or _env("PARALLEL_API_KEY")
        self.firecrawl_key = firecrawl_key or _env("FIRECRAWL_API_KEY")
        self.tinyfish_key = tinyfish_key or _env("TINYFISH_API_KEY")
        self.proxy = proxy
        self.order = tuple(order) if order else DEFAULT_ORACLES

    def available(self) -> list[str]:
        """Providers with a usable key (DuckDuckGo is keyless), in preference order."""
        have = set()
        if self.serpapi_key:
            have.add("serpapi")
        if self.tavily_key:
            have.add("tavily")
        if self.brave_key:
            have.add("brave")
        if self.serper_key:
            have.add("serper")
        if self.exa_key:
            have.add("exa")
        if self.parallel_key:
            have.add("parallel")
        if self.firecrawl_key:
            have.add("firecrawl")
        if self.tinyfish_key:
            have.add("tinyfish")
        have.add("duckduckgo")
        if self.searxng_url:
            have.add("searxng")
        return [p for p in self.order if p in have]


def _proxies(cfg):
    return {"http": cfg.proxy, "https": cfg.proxy} if cfg.proxy else None


# Pacing state for Brave's rate limit.
_brave_last = 0.0


def _brave_interval() -> float:
    return round(random.uniform(1.037, 1.073), 3)


def _brave_pace():
    global _brave_last
    wait = _brave_interval() - (time.monotonic() - _brave_last)
    if wait > 0:
        time.sleep(wait)
    _brave_last = time.monotonic()


def _retry_after_seconds(resp, default=1.0):
    ra = (resp.headers.get("Retry-After") or "").strip()
    try:
        return max(default, float(ra))
    except ValueError:
        return default


def _norm(link, title="", snippet="") -> dict:
    return {"link": (link or "").strip(), "title": (title or "").strip(),
            "snippet": (snippet or "").strip()}


_SITE_RE = re.compile(r"\bsite:(\S+)", re.I)


def _domain_label(domain: str) -> str:
    """The registrable-ish label of a domain."""
    parts = [p for p in domain.split(".") if p]
    if len(parts) >= 2:
        return parts[-2]
    return parts[0] if parts else ""


def divine_translate(query: str) -> tuple[str, list[str]]:
    """Map a Google-style query to (translated_query, include_domains)."""
    raw = [d.strip('"').rstrip("/") for d in _SITE_RE.findall(query)]
    domains = [d.split("/")[0] for d in raw if d]
    q = _SITE_RE.sub(" ", query)
    q = re.sub(r"\bfiletype:(\S+)", r"\1", q, flags=re.I)
    q = re.sub(r"\b(?:inurl|intitle|ext):", " ", q, flags=re.I)
    q = re.sub(r"\s+", " ", q.replace('"', " ")).strip()
    if not q:
        q = _domain_label(domains[0]) if domains else ""
    return q, domains


def _ensure_query_terms(query: str) -> str:
    """Append the domain label as a plain term if the query is only operators."""
    stripped = _SITE_RE.sub(" ", query)
    stripped = re.sub(r"\b(?:filetype|inurl|intitle|ext):\S+", " ", stripped, flags=re.I)
    stripped = re.sub(r"\s+", " ", stripped).strip().strip('"')
    if stripped:
        return query
    domains = [d.strip('"').rstrip("/").split("/")[0] for d in _SITE_RE.findall(query)]
    label = _domain_label(domains[0]) if domains else ""
    return f"{query} {label}".strip() if label else query


# Providers: each returns (ok, results).

def _serpapi(query, cfg, max_results):
    if not cfg.serpapi_key or requests is None:
        return False, []
    try:
        r = requests.get("https://serpapi.com/search.json",
                         params={"engine": "google", "q": query,
                                 "num": min(100, max_results),
                                 "api_key": cfg.serpapi_key, "output": "json"},
                         timeout=30, proxies=_proxies(cfg))
        r.raise_for_status()
        data = r.json()
    except Exception as e:  # noqa: BLE001
        msg = str(e).replace(cfg.serpapi_key, "***") if cfg.serpapi_key else str(e)
        print(f"[oracle] serpapi error: {msg}")
        return False, []
    return True, [_norm(i.get("link"), i.get("title"), i.get("snippet"))
                  for i in data.get("organic_results", []) if i.get("link")]


def _tavily(query, cfg, max_results):
    if not cfg.tavily_key or requests is None:
        return False, []
    q, domains = divine_translate(query)
    if not q:
        print("[oracle] tavily: query empty after operator strip; skipping")
        return False, []
    body = {"query": q, "search_depth": "basic",
            "max_results": max(5, min(max_results, 20)), "include_answer": False}
    if domains:
        body["include_domains"] = domains[:20]
    try:
        r = requests.post("https://api.tavily.com/search", json=body,
                          headers={"Content-Type": "application/json",
                                   "Authorization": f"Bearer {cfg.tavily_key}"},
                          timeout=30, proxies=_proxies(cfg))
        r.raise_for_status()
        data = r.json()
    except Exception as e:  # noqa: BLE001
        print(f"[oracle] tavily error: {e}")
        return False, []
    return True, [_norm(i.get("url"), i.get("title"), i.get("content"))
                  for i in data.get("results", []) if i.get("url")]


def _brave(query, cfg, max_results):
    if not cfg.brave_key or requests is None:
        return False, []
    url = "https://api.search.brave.com/res/v1/web/search"
    headers = {"Accept": "application/json", "X-Subscription-Token": cfg.brave_key}
    params = {"q": query, "count": min(20, max_results)}
    for attempt in range(2):
        _brave_pace()
        try:
            r = requests.get(url, headers=headers, params=params,
                             timeout=20, proxies=_proxies(cfg))
            if r.status_code == 429 and attempt == 0:
                time.sleep(min(_retry_after_seconds(r), 10.0))
                continue
            r.raise_for_status()
            data = r.json()
        except Exception as e:  # noqa: BLE001
            print(f"[oracle] brave error: {e}")
            return False, []
        return True, [_norm(i.get("url"), i.get("title"), i.get("description"))
                      for i in data.get("web", {}).get("results", []) if i.get("url")]
    return False, []


def _is_ddg_ad(href: str) -> bool:
    """True if the href is a DuckDuckGo sponsored link."""
    h = (href or "").lower()
    return "duckduckgo.com/y.js" in h or "ad_domain=" in h or "ad_provider=" in h


def _duckduckgo(query, cfg, max_results):
    if requests is None or BeautifulSoup is None:
        return False, []
    try:
        r = requests.post("https://html.duckduckgo.com/html/",
                          data={"q": _ensure_query_terms(query)},
                          headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"}, timeout=15,
                          proxies=_proxies(cfg))
        r.raise_for_status()
        soup = BeautifulSoup(r.text, "html.parser")
    except Exception as e:  # noqa: BLE001
        print(f"[oracle] duckduckgo error: {e}")
        return False, []
    out = []
    for div in soup.find_all("div", class_="result__body"):
        a = div.find("a", class_="result__a")
        if a and a.get("href") and not _is_ddg_ad(a.get("href")):
            out.append(_norm(a.get("href"), a.get_text(strip=True), ""))
        if len(out) >= max_results:
            break
    return True, out


def _searxng(query, cfg, max_results):
    if not cfg.searxng_url or requests is None:
        return False, []
    try:
        r = requests.get(f"{cfg.searxng_url.rstrip('/')}/search",
                         params={"q": query, "format": "json"}, timeout=20,
                         proxies=_proxies(cfg))
        r.raise_for_status()
        data = r.json()
    except Exception as e:  # noqa: BLE001
        print(f"[oracle] searxng error: {e}")
        return False, []
    return True, [_norm(i.get("url"), i.get("title"), i.get("content"))
                  for i in (data.get("results", []) or [])[:max_results] if i.get("url")]


def _serper(query, cfg, max_results):
    if not cfg.serper_key or requests is None:
        return False, []
    per_page = 10
    pages = (max(1, max_results) + per_page - 1) // per_page
    out, seen, ran = [], set(), False
    for page in range(1, pages + 1):
        try:
            r = requests.post("https://google.serper.dev/search",
                              json={"q": query, "num": per_page, "page": page},
                              headers={"X-API-KEY": cfg.serper_key,
                                       "Content-Type": "application/json"},
                              timeout=30, proxies=_proxies(cfg))
            r.raise_for_status()
            data = r.json()
        except Exception as e:  # noqa: BLE001
            print(f"[oracle] serper error: {e}")
            break
        ran = True
        organic = data.get("organic") or []
        for i in organic:
            link = i.get("link")
            if link and link not in seen:
                seen.add(link)
                out.append(_norm(link, i.get("title"), i.get("snippet")))
        if len(organic) < per_page or len(out) >= max_results:
            break
    if not ran:
        return False, []
    return True, out[:max_results]


def _exa(query, cfg, max_results):
    if not cfg.exa_key or requests is None:
        return False, []
    q, domains = divine_translate(query)
    if not q:
        print("[oracle] exa: query empty after operator strip; skipping")
        return False, []
    body = {"query": q, "numResults": min(100, max_results),
            "contents": {"highlights": True}}
    if domains:
        body["includeDomains"] = domains[:1000]
    try:
        r = requests.post("https://api.exa.ai/search", json=body,
                          headers={"Content-Type": "application/json",
                                   "x-api-key": cfg.exa_key},
                          timeout=30, proxies=_proxies(cfg))
        r.raise_for_status()
        data = r.json()
    except Exception as e:  # noqa: BLE001
        print(f"[oracle] exa error: {e}")
        return False, []
    out = []
    for i in data.get("results", []):
        url = i.get("url")
        if not url:
            continue
        hl = i.get("highlights")
        snippet = " ".join(hl) if isinstance(hl, list) else (i.get("text") or "")
        out.append(_norm(url, i.get("title"), snippet))
    return True, out


def _parallel(query, cfg, max_results):
    if not cfg.parallel_key or requests is None:
        return False, []
    q, _ = divine_translate(query)
    if not q:
        print("[oracle] parallel: query empty after operator strip; skipping")
        return False, []
    body = {"search_queries": [q],
            "advanced_settings": {"max_results": max(5, min(max_results, 40))}}
    try:
        r = requests.post("https://api.parallel.ai/v1/search", json=body,
                          headers={"Content-Type": "application/json",
                                   "x-api-key": cfg.parallel_key},
                          timeout=30, proxies=_proxies(cfg))
        r.raise_for_status()
        data = r.json()
    except Exception as e:  # noqa: BLE001
        print(f"[oracle] parallel error: {e}")
        return False, []
    out = []
    for i in data.get("results", []):
        url = i.get("url")
        if not url:
            continue
        exc = i.get("excerpts")
        snippet = " ".join(exc) if isinstance(exc, list) else (exc or "")
        out.append(_norm(url, i.get("title"), snippet))
    return True, out


def _firecrawl(query, cfg, max_results):
    if not cfg.firecrawl_key or requests is None:
        return False, []
    body = {"query": query[:500], "limit": min(100, max_results),
            "sources": ["web"]}
    try:
        r = requests.post("https://api.firecrawl.dev/v2/search", json=body,
                          headers={"Content-Type": "application/json",
                                   "Authorization": f"Bearer {cfg.firecrawl_key}"},
                          timeout=30, proxies=_proxies(cfg))
        r.raise_for_status()
        data = r.json()
    except Exception as e:  # noqa: BLE001
        print(f"[oracle] firecrawl error: {e}")
        return False, []
    web = (data.get("data") or {}).get("web") or []
    return True, [_norm(i.get("url"), i.get("title"), i.get("description"))
                  for i in web if i.get("url")]


def _tinyfish(query, cfg, max_results):
    if not cfg.tinyfish_key or requests is None:
        return False, []
    q, domains = divine_translate(query)
    if not q:
        print("[oracle] tinyfish: query empty after operator strip; skipping")
        return False, []
    base = {"query": q}
    if domains:
        base["include_domains"] = ",".join(domains)
    out, seen, ran = [], set(), False
    for page in range(0, 11):
        try:
            r = requests.get("https://api.search.tinyfish.ai/",
                             params=dict(base, page=page),
                             headers={"X-API-Key": cfg.tinyfish_key},
                             timeout=30, proxies=_proxies(cfg))
            r.raise_for_status()
            data = r.json()
        except Exception as e:  # noqa: BLE001
            print(f"[oracle] tinyfish error: {e}")
            break
        ran = True
        results = data.get("results", []) or []
        added = 0
        for i in results:
            url = i.get("url")
            if url and url not in seen:
                seen.add(url)
                out.append(_norm(url, i.get("title"), i.get("snippet")))
                added += 1
        if not results or added == 0 or len(out) >= max_results:
            break
    if not ran:
        return False, []
    return True, out[:max_results]


_ORACLES = {"serpapi": _serpapi, "serper": _serper, "tavily": _tavily,
              "brave": _brave, "exa": _exa, "parallel": _parallel,
              "firecrawl": _firecrawl, "tinyfish": _tinyfish,
              "duckduckgo": _duckduckgo, "searxng": _searxng}


def divine(query: str, cfg: OracleConfig = None, max_results: int = 20,
           provider: str = "", on_call=None) -> list[dict]:
    """Run the query through the first usable provider, with fallback."""
    cfg = cfg or OracleConfig()
    order = [provider] if provider else cfg.available()
    for name in order:
        fn = _ORACLES.get(name)
        if fn is None:
            continue
        ok, results = fn(query, cfg, max_results)
        if ok:
            if on_call:
                on_call(name, 1)
            return results
    return []


def active_oracle(cfg: OracleConfig = None) -> str:
    """The provider that search() would use first, or '' if none."""
    cfg = cfg or OracleConfig()
    avail = cfg.available()
    return avail[0] if avail else ""
