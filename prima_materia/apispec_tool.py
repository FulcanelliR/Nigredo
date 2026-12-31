# nigredo, a two-engine recon and active-scan orchestrator for authorized
# penetration testing.
# Copyright (C) 2026 Fulcanelli Rosetta
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, either version 3 of the License, or (at your option) any
# later version. It is distributed WITHOUT ANY WARRANTY; see the GNU AGPL for
# details <https://www.gnu.org/licenses/>.
"""Discover and parse API specifications (OpenAPI 3.x / Swagger 2.0)."""
from __future__ import annotations

import csv
import glob
import json
from pathlib import Path
from typing import List, Optional
from urllib.parse import urlparse

from .apiroute_tool import _load_spec_text, purify_spec

# Well-known OpenAPI/Swagger locations
SPEC_PATHS = [
    "/openapi.json", "/openapi.yaml", "/swagger.json", "/swagger.yaml",
    "/swagger/v1/swagger.json", "/v2/api-docs", "/v3/api-docs", "/api-docs",
    "/api/swagger.json", "/api/openapi.json", "/api/v1/openapi.json",
    "/v3/api-docs/swagger-config", "/.well-known/openapi.json",
]

_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"


def _looks_like_spec(obj) -> bool:
    return isinstance(obj, dict) and ("paths" in obj) and (
        str(obj.get("openapi", "")).startswith("3") or str(obj.get("swagger", "")).startswith("2"))


def _safe_host(origin: str) -> str:
    netloc = urlparse(origin).netloc or origin
    return "".join(c if (c.isalnum() or c in "._-") else "_" for c in netloc)


def _origins(web_pool_file) -> List[str]:
    out, seen = [], set()
    try:
        lines = Path(web_pool_file).read_text(errors="replace").splitlines()
    except OSError:
        return out
    for line in lines:
        u = line.strip()
        if not u:
            continue
        pu = urlparse(u)
        if not pu.scheme or not pu.hostname:
            continue
        origin = "%s://%s" % (pu.scheme, pu.netloc)
        if origin not in seen:
            seen.add(origin)
            out.append(origin)
    return out


def _fetch(url: str, proxy: str = "", timeout: float = 12.0):
    import urllib.request

    class _SameHostRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            import urllib.parse as _up
            try:
                if _up.urlparse(newurl).hostname == _up.urlparse(req.full_url).hostname:
                    return super().redirect_request(req, fp, code, msg, headers, newurl)
            except Exception:  # noqa: BLE001
                pass
            return None

    handlers = [_SameHostRedirect()]
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, headers={"User-Agent": _UA,
                                               "Accept": "application/json, */*"})
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.read(8388608).decode("utf-8", "replace")
    except Exception:  # noqa: BLE001
        return None, ""


def run_apispec(tc, web_pool_file, outdir, command_log=None,
                assume_yes: bool = False, dry_run: bool = False) -> Optional[Path]:
    """Discover and parse API specs across the in-scope pool."""
    outdir = Path(outdir)
    origins = _origins(web_pool_file)
    proxy = getattr(tc, "forward_proxy", "") or ""

    msg = "[apispec] probing %d spec path(s) across %d in-scope origin(s)" % (
        len(SPEC_PATHS), len(origins))
    print(msg)
    if command_log is not None:
        try:
            command_log.write("apispec: %s\n" % msg)
        except Exception:  # noqa: BLE001
            pass
    if not origins:
        print("[apispec] no in-scope origins; nothing to do")
        return None
    if dry_run:
        print("[apispec] dry-run: would fetch %d spec path(s) per origin" % len(SPEC_PATHS))
        return None

    rows = []
    found = 0
    for origin in origins:
        host = _safe_host(origin)
        for i, path in enumerate(SPEC_PATHS):
            status, body = _fetch(origin.rstrip("/") + path, proxy)
            if status != 200 or not body:
                continue
            spec = _load_spec_text(body)
            if not _looks_like_spec(spec):
                continue
            spec_file = outdir / ("openapi_%s_%d.json" % (host, i))
            try:
                spec_file.write_text(json.dumps(spec), encoding="utf-8")
            except OSError:
                pass
            routes = purify_spec(spec, source=path)
            found += 1
            print("[apispec] %s%s -> OpenAPI/Swagger with %d route(s)"
                  % (origin, path, len(routes)))
            for r in routes:
                rows.append([origin, path, r["method"], r["path_template"],
                             ",".join(sorted((r.get("param_samples") or {}).keys())),
                             r.get("content_type") or ""])

    if not rows and not found:
        print("[apispec] no API specifications found")
    csv_path = outdir / "apispec_endpoints.csv"
    with open(csv_path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["origin", "spec_path", "method", "endpoint", "path_params",
                    "content_type"])
        for row in rows:
            w.writerow(row)
    print("[apispec] done: %d spec(s), %d documented endpoint(s) -> %s"
          % (found, len(rows), csv_path.name))
    return csv_path


def apispec_findings(outdir: Path) -> List[dict]:
    """Rows for the report sheet, from apispec_endpoints.csv (stdlib)."""
    outdir = Path(outdir)
    rows: List[dict] = []
    for fp in sorted(glob.glob(str(outdir / "apispec_endpoints.csv"))):
        try:
            with open(fp, newline="", encoding="utf-8", errors="replace") as fh:
                r = csv.reader(fh)
                next(r, None)
                for row in r:
                    if len(row) >= 6:
                        rows.append({"origin": row[0], "spec_path": row[1],
                                     "method": row[2], "endpoint": row[3],
                                     "path_params": row[4], "content_type": row[5]})
        except OSError:
            continue
    return rows
