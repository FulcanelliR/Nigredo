# nigredo, a two-engine recon and active-scan orchestrator for authorized
# penetration testing.
# Copyright (C) 2026 Fulcanelli Rosetta
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, either version 3 of the License, or (at your option) any
# later version. It is distributed WITHOUT ANY WARRANTY; see the GNU AGPL for
# details <https://www.gnu.org/licenses/>.
"""Detect GraphQL endpoints and enumerate the schema via introspection."""
from __future__ import annotations

import glob
import json
from pathlib import Path
from typing import Dict, List, Optional
from urllib.parse import urlparse

_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"

GRAPHQL_PATHS = ["/graphql", "/api/graphql", "/v1/graphql", "/graphql/v1",
                 "/query", "/gql", "/api/gql"]

# Standard introspection query.
INTROSPECTION_QUERY = (
    "query IntrospectionQuery { __schema { "
    "queryType { name } mutationType { name } subscriptionType { name } "
    "types { name kind } } }"
)


def solve_introspection(json_text: str) -> Optional[Dict]:
    """Summarize an introspection response, or None if it is not one."""
    try:
        data = json.loads(json_text)
    except (json.JSONDecodeError, ValueError):
        return None
    schema = (data.get("data") or {}).get("__schema") if isinstance(data, dict) else None
    if not isinstance(schema, dict):
        return None
    types = schema.get("types") or []
    # Non-internal type names.
    type_names = sorted(t.get("name", "") for t in types
                        if isinstance(t, dict) and t.get("name")
                        and not str(t.get("name")).startswith("__"))
    def _root(key):
        v = schema.get(key)
        return v.get("name") if isinstance(v, dict) and v else ""
    return {
        "introspection_enabled": True,
        "query_type": _root("queryType"),
        "mutation_type": _root("mutationType"),
        "subscription_type": _root("subscriptionType"),
        "type_count": len(type_names),
        "types": type_names,
    }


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


def _post_introspection(url: str, proxy: str = "", timeout: float = 12.0):
    import urllib.request

    class _SameHostRedirect(urllib.request.HTTPRedirectHandler):
        # follow a redirect only when it stays on the same host.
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
    body = json.dumps({"query": INTROSPECTION_QUERY}).encode("utf-8")
    req = urllib.request.Request(url, data=body, method="POST", headers={
        "User-Agent": _UA, "Content-Type": "application/json",
        "Accept": "application/json"})
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.read(8388608).decode("utf-8", "replace")
    except Exception:  # noqa: BLE001
        return None, ""


def run_graphql(tc, web_pool_file, outdir, command_log=None,
                assume_yes: bool = False, dry_run: bool = False) -> Optional[Path]:
    """Probe GraphQL endpoints across the pool and enumerate schemas via introspection."""
    outdir = Path(outdir)
    origins = _origins(web_pool_file)
    proxy = getattr(tc, "forward_proxy", "") or ""

    msg = "[graphql] probing %d path(s) across %d in-scope origin(s)" % (
        len(GRAPHQL_PATHS), len(origins))
    print(msg)
    if command_log is not None:
        try:
            command_log.write("graphql: %s\n" % msg)
        except Exception:  # noqa: BLE001
            pass
    if not origins:
        print("[graphql] no in-scope origins; nothing to do")
        return None
    if dry_run:
        print("[graphql] dry-run: would POST introspection to %d path(s) per origin"
              % len(GRAPHQL_PATHS))
        return None

    import csv
    rows = []
    for origin in origins:
        host = _safe_host(origin)
        for path in GRAPHQL_PATHS:
            status, body = _post_introspection(origin.rstrip("/") + path, proxy)
            if status != 200 or not body:
                continue
            summary = solve_introspection(body)
            if not summary:
                continue
            (outdir / ("graphql_%s.json" % host)).write_text(
                json.dumps({"origin": origin, "path": path, "schema": summary},
                           indent=2), encoding="utf-8")
            print("[graphql] %s%s: introspection OPEN, %d type(s)"
                  % (origin, path, summary["type_count"]))
            rows.append([origin, path, "yes", summary["type_count"],
                         summary["query_type"], summary["mutation_type"],
                         summary["subscription_type"]])
            break

    csv_path = outdir / "graphql_endpoints.csv"
    with open(csv_path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["origin", "path", "introspection_open", "type_count",
                    "query_type", "mutation_type", "subscription_type"])
        for row in rows:
            w.writerow(row)
    print("[graphql] done: %d endpoint(s) with open introspection -> %s"
          % (len(rows), csv_path.name))
    return csv_path


def graphql_findings(outdir: Path) -> List[dict]:
    """Rows for the report sheet, from graphql_endpoints.csv (stdlib)."""
    import csv
    outdir = Path(outdir)
    rows: List[dict] = []
    for fp in sorted(glob.glob(str(outdir / "graphql_endpoints.csv"))):
        try:
            with open(fp, newline="", encoding="utf-8", errors="replace") as fh:
                r = csv.reader(fh)
                next(r, None)
                for row in r:
                    if len(row) >= 7:
                        rows.append({"origin": row[0], "path": row[1],
                                     "introspection_open": row[2],
                                     "type_count": row[3], "query_type": row[4],
                                     "mutation_type": row[5],
                                     "subscription_type": row[6]})
        except OSError:
            continue
    return rows
