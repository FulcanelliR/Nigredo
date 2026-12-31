# This file is part of Nigredo.
#
# Nigredo is free software: you can redistribute it and/or modify it under the
# terms of the GNU General Public License as published by the Free Software
# Foundation, either version 3 of the License, or (at your option) any later
# version. See <https://www.gnu.org/licenses/> for details.
"""Merge WAF/CDN signals from existing artifacts into a per-host view."""
from __future__ import annotations

import csv
import json
from pathlib import Path
from urllib.parse import urlsplit


def _host_of(url: str) -> str:
    """Lowercased hostname from a URL or a bare host[:port]; '' if unusable."""
    if not url:
        return ""
    try:
        parts = urlsplit(url if "://" in url else f"http://{url}")
        return (parts.hostname or url).strip().lower()
    except ValueError:
        return url.strip().lower()


def waf_from_httpx(outdir) -> dict:
    """host -> {'name': cdn_name, 'type': cdn_type}, from httpx -cdn output."""
    from .prospect import solve_httpx
    out: dict = {}
    for r in solve_httpx(Path(outdir) / "httpx_output.jsonl"):
        host = _host_of(r.get("url", ""))
        name = (r.get("cdn") or "").strip()
        if not host or not name:
            continue
        ctype = (r.get("cdn_type") or "").strip().lower()
        cur = out.setdefault(host, {"name": name, "type": ctype})
        if not cur.get("type") and ctype:
            cur["type"] = ctype
    return out


def waf_from_nuclei(outdir) -> dict:
    """host -> set of WAF vendor names, from the nuclei waf-detect template."""
    out: dict = {}
    base = Path(outdir)
    for p in list(base.glob("nuclei*.jsonl")) + list(base.glob("nuclei*.json")):
        try:
            text = p.read_text(errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                o = json.loads(line)
            except ValueError:
                continue
            tid = o.get("template-id") or o.get("templateID") or o.get("template_id") or ""
            if tid != "waf-detect":
                continue
            host = _host_of(o.get("matched-at") or o.get("matched_at")
                            or o.get("host") or "")
            if not host:
                continue
            vendor = (o.get("matcher-name") or o.get("matcher_name") or "").strip()
            bucket = out.setdefault(host, set())
            if vendor:
                bucket.add(vendor)
    return out


def waf_from_funnelweb(outdir) -> dict:
    """host -> set of WAF strings, from FunnelWeb report rows with Category 'waf'."""
    out: dict = {}
    base = Path(outdir)
    candidates: list = []
    for pat in ("funnelweb_*/raw.csv", "*/raw.csv",
                "funnelweb_*/report.csv", "*/report.csv"):
        candidates += sorted(base.glob(pat))
    seen_dirs = set()
    for p in candidates:
        parent = p.parent.resolve()
        if parent in seen_dirs:
            continue
        seen_dirs.add(parent)
        try:
            with open(p, newline="", encoding="utf-8", errors="replace") as f:
                r = csv.reader(f)
                header = next(r, None)
                ci, di, ui = 0, 1, 2
                if header:
                    low = [h.strip().lower() for h in header]
                    if "category" in low:
                        ci = low.index("category")
                    if "detail" in low:
                        di = low.index("detail")
                    for cand in ("source url", "source", "url"):
                        if cand in low:
                            ui = low.index(cand)
                            break
                for row in r:
                    if len(row) <= max(ci, di):
                        continue
                    if (row[ci] or "").strip().lower() != "waf":
                        continue
                    detail = (row[di] or "").strip()
                    if not detail:
                        continue
                    host = _host_of(row[ui]) if len(row) > ui else ""
                    out.setdefault(host, set()).add(detail)
        except (OSError, StopIteration):
            pass
    return out


def merge_waf(outdir) -> list:
    """Merge the three WAF/CDN signals into per-host rows."""
    base = Path(outdir)
    httpx = waf_from_httpx(base)
    nuclei = waf_from_nuclei(base)
    fw = waf_from_funnelweb(base)

    hosts = (set(httpx) | set(nuclei) | set(fw)) - {""}
    rows: list = []
    for host in hosts:
        vendors: set = set()
        sources: list = []
        ctype = ""
        if host in httpx:
            sources.append("httpx")
            if httpx[host].get("name"):
                vendors.add(httpx[host]["name"])
            ctype = httpx[host].get("type", "")
        if host in nuclei:
            sources.append("nuclei")
            vendors |= nuclei[host]
            ctype = ctype or "waf"
        if host in fw:
            sources.append("funnelweb")
            vendors |= fw[host]
        rows.append({
            "host": host,
            "vendors": ", ".join(sorted(vendors)),
            "type": ctype,
            "sources": ", ".join(sources),
            "note": "" if vendors else "WAF/CDN present, vendor not identified",
            "_n": len(sources),
        })
    rows.sort(key=lambda r: (-r["_n"], r["host"]))
    if fw.get(""):
        rows.append({
            "host": "(site-wide)",
            "vendors": ", ".join(sorted(fw[""])),
            "type": "",
            "sources": "funnelweb",
            "note": "crawl-level signal, host not attributed",
            "_n": 1,
        })
    for r in rows:
        r.pop("_n", None)
    return rows
