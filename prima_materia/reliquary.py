"""Online PoC-exploit lookup for the client's CVEs."""
from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

API_BASE = "https://poc-in-github.motikan2010.net/api/v1/"

@dataclass
class PoCEntry:
    cve_id: str
    html_url: str
    description: str = ""
    stars: int = 0

@dataclass
class CacheResult:
    query: str
    kind: str
    pocs: list = field(default_factory=list)

class _RateLimited(Exception):
    """The PoC API rate-limited us; carries Retry-After seconds."""
    def __init__(self, retry_after: float = 0.0):
        super().__init__("rate limited")
        self.retry_after = retry_after

class _RateLimiter:
    """Shared politeness and adaptive backoff across worker threads."""
    def __init__(self, base_delay: float = 0.5):
        self._lock = threading.Lock()
        self._cooldown_until = 0.0
        self.base_delay = base_delay

    def wait(self) -> None:
        with self._lock:
            delay = max(self.base_delay, self._cooldown_until - time.monotonic())
        if delay > 0:
            time.sleep(delay)

    def trip(self, retry_after: float = 0.0) -> None:
        with self._lock:
            backoff = retry_after if retry_after > 0 else max(2.0, self.base_delay * 4)
            self._cooldown_until = max(self._cooldown_until,
                                       time.monotonic() + backoff)
            self.base_delay = min(self.base_delay * 1.5, 5.0)
            print(f"[Cache (Stockpiler Exp)] PoC API asked us to slow down, "
                  f"backing off {backoff:.0f}s")

def _api_get(params: dict, timeout: int = 15) -> dict | None:
    """One GET to the PoC-in-GitHub API, returning parsed JSON or None."""
    url = API_BASE + "?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as e:
        if e.code in (429, 403):
            ra = 0.0
            try:
                ra = float(e.headers.get("Retry-After", "") or 0) if e.headers else 0.0
            except (ValueError, TypeError):
                ra = 0.0
            raise _RateLimited(ra)
        return None
    except Exception:  # noqa: BLE001
        return None

def _lookup_with_backoff(params: dict, limiter: "_RateLimiter",
                         max_retries: int = 3, cve_hint: str = "") -> list:
    """Fetch and parse one query, retrying with shared backoff on rate-limit."""
    for attempt in range(max_retries + 1):
        limiter.wait()
        try:
            data = _api_get(params)
        except _RateLimited as e:
            if attempt >= max_retries:
                print(f"[Cache (Stockpiler Exp)] rate-limited after {max_retries} "
                      f"back-offs; giving up on {params}")
                return []
            limiter.trip(e.retry_after)
            continue
        return _parse_pocs(data, cve_hint=cve_hint)
    return []

def _parse_pocs(data: dict, cve_hint: str = "") -> list:
    """Pull PoCEntry list out of the API's {"pocs":[...]} response."""
    out = []
    for p in (data or {}).get("pocs", []) or []:
        url = p.get("html_url", "") or ""
        if not url:
            continue
        try:
            stars = int(p.get("stargazers_count", 0) or 0)
        except (ValueError, TypeError):
            stars = 0
        out.append(PoCEntry(
            cve_id=p.get("cve_id", cve_hint) or cve_hint,
            html_url=url,
            description=(p.get("description") or "").strip(),
            stars=stars,
        ))
    out.sort(key=lambda e: e.stars, reverse=True)
    return out

def lookup_cve(cve_id: str, delay: float = 0.5, limiter: "_RateLimiter | None" = None,
               max_retries: int = 3) -> CacheResult:
    """Look up PoCs for one exact CVE ID (shared-limiter aware, backs off on 429)."""
    cve_id = cve_id.strip().upper()
    lim = limiter or _RateLimiter(base_delay=delay)
    pocs = _lookup_with_backoff({"cve_id": cve_id}, lim, max_retries, cve_hint=cve_id)
    return CacheResult(query=cve_id, kind="cve", pocs=pocs)

def lookup_tech(tech: str, delay: float = 0.5, limiter: "_RateLimiter | None" = None,
                max_retries: int = 3) -> CacheResult:
    """Supplementary: fuzzy search by tech/product name (noisier)."""
    tech = tech.strip()
    lim = limiter or _RateLimiter(base_delay=delay)
    pocs = _lookup_with_backoff({"q": tech}, lim, max_retries)
    return CacheResult(query=tech, kind="tech", pocs=pocs)

def run_cache(outdir: Path, cve_ids: list, tech_names: list | None = None,
              enabled: bool = True) -> Path | None:
    """Look up PoCs for the client's CVEs and tech, writing cache_pocs.json."""
    if not enabled:
        return None
    cve_ids = sorted({c.strip().upper() for c in (cve_ids or []) if c.strip()})
    tech_names = sorted({t.strip() for t in (tech_names or []) if t.strip()})
    if not cve_ids and not tech_names:
        print("[Cache (Stockpiler Exp)] no CVEs or tech to look up, skipping")
        return None

    print(f"[Cache (Stockpiler Exp)] looking up public PoCs for "
          f"{len(cve_ids)} CVE(s)"
          + (f" + {len(tech_names)} tech name(s)" if tech_names else "")
          + " via poc-in-github API…")

    results: list = []
    hit_cves = 0
    limiter = _RateLimiter(base_delay=0.5)
    if cve_ids:
        workers = min(5, len(cve_ids))
        with ThreadPoolExecutor(max_workers=workers) as ex:
            cve_results = list(ex.map(
                lambda c: lookup_cve(c, limiter=limiter), cve_ids))
        for r in cve_results:
            results.append(r)
            if r.pocs:
                hit_cves += 1
    for tech in tech_names:
        results.append(lookup_tech(tech, limiter=limiter))

    total_pocs = sum(len(r.pocs) for r in results)
    if hit_cves:
        print(f"[Cache (Stockpiler Exp)] {hit_cves}/{len(cve_ids)} CVE(s) have "
              f"public PoCs, {total_pocs} exploit URL(s) recorded. See the "
              f"'Cache' report tab (review before running, some PoCs are malware).")
    else:
        print(f"[Cache (Stockpiler Exp)] no public PoCs found for the client's CVEs.")

    out = Path(outdir) / "cache_pocs.json"
    payload = []
    for r in results:
        payload.append({
            "query": r.query, "kind": r.kind,
            "pocs": [{"cve_id": p.cve_id, "url": p.html_url,
                      "description": p.description, "stars": p.stars}
                     for p in r.pocs],
        })
    out.write_text(json.dumps(payload, indent=2))

    log = Path(outdir) / "cache_pocs.log"
    lines = ["Cache (Stockpiler Exp), public PoC lookup",
             "WARNING: PoCs are third-party; some may be fake or malware. "
             "Review source before executing.", ""]
    for r in results:
        if not r.pocs:
            continue
        lines.append(f"[{r.kind.upper()}] {r.query}")
        for p in r.pocs:
            lines.append(f"    {p.html_url}  ({p.stars})  {p.description[:100]}")
        lines.append("")
    log.write_text("\n".join(lines))
    return out
