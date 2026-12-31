"""Add Snyk reference URLs to retire.js findings via SerpAPI."""
from __future__ import annotations

import json
import re
from pathlib import Path

_SNYK_PKG_RE = re.compile(r"https://security\.snyk\.io/package/[^\s\"'<>]+", re.IGNORECASE)

def _constructed_url(component: str, version: str) -> str:
    """Build the npm Snyk package URL directly."""
    comp = (component or "").strip()
    ver = (version or "").strip()
    if not comp:
        return ""
    from urllib.parse import quote
    base = f"https://security.snyk.io/package/npm/{quote(comp, safe='')}"
    return f"{base}/{quote(ver, safe='')}" if ver else base

def _serpapi_snyk_url(component: str, version: str, api_key: str) -> str:
    """SerpAPI search for the Snyk page; return the first Snyk package URL found."""
    try:
        from serpapi import search as serp_search
    except ImportError:
        return ""
    query = f"snyk {component} {version}".strip()
    try:
        results = serp_search({"q": query, "api_key": api_key, "num": 10})
        data = results.as_dict() if hasattr(results, "as_dict") else dict(results)
    except Exception:  # noqa: BLE001
        return ""
    for item in data.get("organic_results", []) or []:
        link = item.get("link", "") or ""
        if _SNYK_PKG_RE.match(link):
            return link
    blob = json.dumps(data)
    m = _SNYK_PKG_RE.search(blob)
    return m.group(0) if m else ""

def enrich(outdir: Path, api_key: str = "") -> list[list]:
    """Read retire.js findings, add a Snyk URL per component, and return rows."""
    outdir = Path(outdir)
    finding_files = list(outdir.glob("*/js/retirejs_findings.json"))
    if not finding_files:
        return []

    cache_path = outdir / ".snyk_url_cache.json"
    cache = {}
    if cache_path.is_file():
        try:
            cache = json.loads(cache_path.read_text())
        except ValueError:
            cache = {}

    seen = {}
    for ff in finding_files:
        try:
            data = json.loads(ff.read_text(errors="replace"))
        except ValueError:
            continue
        entries = data.get("data") if isinstance(data, dict) else data
        for entry in entries or []:
            fpath = entry.get("file", "")
            for result in entry.get("results", []) or []:
                comp = result.get("component", "")
                ver = result.get("version", "")
                for vuln in result.get("vulnerabilities", []) or []:
                    idents = vuln.get("identifiers", {}) or {}
                    cves = idents.get("CVE", []) or []
                    ghsa = idents.get("githubID", "") or ""
                    sev = (vuln.get("severity", "") or "").upper()
                    key = f"{comp}\t{ver}\t{','.join(cves)}\t{ghsa}"
                    if key not in seen:
                        seen[key] = {
                            "component": comp, "version": ver, "severity": sev,
                            "cve": ", ".join(cves), "ghsa": ghsa, "file": fpath,
                        }

    rows = []
    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    for key, f in sorted(seen.items(),
                         key=lambda kv: sev_rank.get(kv[1]["severity"], 4)):
        cv_key = f"{f['component']}\t{f['version']}"
        if cv_key in cache:
            snyk_url = cache[cv_key]
        else:
            snyk_url = ""
            if api_key:
                snyk_url = _serpapi_snyk_url(f["component"], f["version"], api_key)
            if not snyk_url:
                snyk_url = _constructed_url(f["component"], f["version"])
            cache[cv_key] = snyk_url
        rows.append([f["component"], f["version"], f["severity"], f["cve"],
                     f["ghsa"], snyk_url, f["file"]])

    try:
        cache_path.write_text(json.dumps(cache, indent=2))
    except OSError:
        pass
    return rows
