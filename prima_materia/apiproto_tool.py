# nigredo, a two-engine recon and active-scan orchestrator for authorized
# penetration testing.
# Copyright (C) 2026 Fulcanelli Rosetta
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, either version 3 of the License, or (at your option) any
# later version. It is distributed WITHOUT ANY WARRANTY; see the GNU AGPL for
# details <https://www.gnu.org/licenses/>.
"""Parse non-REST API protocols (SOAP/WSDL, OData, JSON-RPC) and flag likely gRPC."""
from __future__ import annotations

import csv
import glob
import json
from pathlib import Path
from typing import List, Optional
from urllib.parse import urlparse
from xml.etree import ElementTree as ET

_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"

WSDL_PATHS = ["/?wsdl", "/service.asmx?wsdl", "/soap?wsdl", "/ws?wsdl",
              "/services?wsdl", "/service.svc?wsdl"]
ODATA_PATHS = ["/odata/$metadata", "/$metadata", "/api/odata/$metadata"]
JSONRPC_PATHS = ["/rpc", "/jsonrpc", "/api/jsonrpc", "/api/rpc", "/json-rpc"]

# Common native-gRPC ports
GRPC_PORTS = {50051, 50052, 9090, 6565, 8980, 7070}


def _localname(tag: str) -> str:
    return tag.split("}", 1)[-1] if "}" in tag else tag


def _safe_xml_root(xml_text: str):
    """Parse untrusted target XML with defusedxml, returning the root or None."""
    try:
        from defusedxml.ElementTree import fromstring as _ff
    except Exception:  # noqa: BLE001
        return None
    try:
        return _ff(xml_text)
    except Exception:  # noqa: BLE001
        return None


# Pure parsers
def solve_wsdl(xml_text: str) -> dict:
    """Service + operation names from a WSDL document (namespace-agnostic)."""
    root = _safe_xml_root(xml_text)
    if root is None:
        return {}
    if _localname(root.tag).lower() not in ("definitions", "description"):
        return {}
    services, operations = [], []
    for el in root.iter():
        ln = _localname(el.tag).lower()
        name = el.get("name")
        if ln == "service" and name:
            services.append(name)
        elif ln == "operation" and name and name not in operations:
            operations.append(name)
    return {"services": services, "operations": operations}


def solve_odata_metadata(xml_text: str) -> List[str]:
    """Entity-set names from an OData $metadata (EDMX) document."""
    root = _safe_xml_root(xml_text)
    if root is None:
        return []
    sets = []
    for el in root.iter():
        if _localname(el.tag) == "EntitySet" and el.get("Name"):
            sets.append(el.get("Name"))
    return sets


def solve_jsonrpc(json_text: str) -> dict:
    """Confirm a JSON-RPC response and extract a method list when present."""
    try:
        data = json.loads(json_text)
    except (json.JSONDecodeError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    if "jsonrpc" not in data and "result" not in data and "error" not in data:
        return {}
    methods: List[str] = []
    res = data.get("result")
    if isinstance(res, list):
        methods = [str(m) for m in res]
    elif isinstance(res, dict):
        for m in res.get("methods", []) or []:
            if isinstance(m, dict) and m.get("name"):
                methods.append(str(m["name"]))
    return {"is_jsonrpc": True, "methods": methods}


def flag_grpc_suspects(results: dict, grpc_ports=None) -> List[dict]:
    """Rows for ports that look like native gRPC."""
    ports = grpc_ports or GRPC_PORTS
    rows: List[dict] = []
    for host, info in (results or {}).items():
        for svc in info.get("services", []):
            try:
                port = int(svc.get("port", 0))
            except (TypeError, ValueError):
                continue
            service = str(svc.get("service", "")).lower()
            product = str(svc.get("product", "")).lower()
            banner = (service + " " + product)
            on_grpc_port = port in ports
            looks_grpc = "grpc" in banner or "h2" in service
            unknown = service in ("", "unknown")
            if looks_grpc or (on_grpc_port and unknown):
                reason = ("banner mentions grpc/h2" if looks_grpc
                          else "open on common gRPC port %d, service unknown" % port)
                rows.append({"host": host, "port": port,
                             "service": svc.get("service", ""), "reason": reason})
    return rows


# Network probing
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


def _opener(proxy: str):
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
    return urllib.request.build_opener(*handlers)


def _get(opener, url: str, timeout: float = 12.0):
    import urllib.request
    req = urllib.request.Request(url, headers={"User-Agent": _UA})
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.read(4194304).decode("utf-8", "replace")
    except Exception:  # noqa: BLE001
        return None, ""


def _post_json(opener, url: str, payload: dict, timeout: float = 12.0):
    import urllib.request
    req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"),
                                 method="POST",
                                 headers={"User-Agent": _UA,
                                          "Content-Type": "application/json"})
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.read(4194304).decode("utf-8", "replace")
    except Exception:  # noqa: BLE001
        return None, ""


def run_apiproto(tc, web_pool_file, outdir, command_log=None,
                 assume_yes: bool = False, dry_run: bool = False) -> Optional[Path]:
    """Probe and parse SOAP/OData/JSON-RPC across the in-scope pool."""
    outdir = Path(outdir)
    origins = _origins(web_pool_file)
    proxy = getattr(tc, "forward_proxy", "") or ""

    print("[apiproto] probing SOAP/OData/JSON-RPC across %d in-scope origin(s)"
          % len(origins))
    if command_log is not None:
        try:
            command_log.write("apiproto: %d origin(s)\n" % len(origins))
        except Exception:  # noqa: BLE001
            pass
    if not origins:
        print("[apiproto] no in-scope origins; nothing to do")
        return None
    if dry_run:
        print("[apiproto] dry-run: would probe SOAP/OData/JSON-RPC endpoints")
        return None

    opener = _opener(proxy)
    rows = []
    for origin in origins:
        base = origin.rstrip("/")
        for path in WSDL_PATHS:
            st, body = _get(opener, base + path)
            if st == 200 and body:
                w = solve_wsdl(body)
                if w:
                    rows.append(["SOAP/WSDL", origin, path,
                                 "services=%s ops=%s" % (",".join(w["services"][:10]),
                                                         ",".join(w["operations"][:20]))])
                    break
        for path in ODATA_PATHS:
            st, body = _get(opener, base + path)
            if st == 200 and body:
                sets = solve_odata_metadata(body)
                if sets:
                    rows.append(["OData", origin, path,
                                 "entity_sets=%s" % ",".join(sets[:30])])
                    break
        for path in JSONRPC_PATHS:
            st, body = _post_json(opener, base + path,
                                  {"jsonrpc": "2.0", "method": "rpc.discover", "id": 1})
            jr = solve_jsonrpc(body) if body else {}
            if not jr:
                st, body = _post_json(opener, base + path,
                                      {"jsonrpc": "2.0", "method": "system.listMethods", "id": 1})
                jr = solve_jsonrpc(body) if body else {}
            if jr:
                rows.append(["JSON-RPC", origin, path,
                             "methods=%s" % ",".join(jr.get("methods", [])[:30])])
                break

    csv_path = outdir / "apiproto_findings.csv"
    with open(csv_path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["protocol", "origin", "endpoint", "detail"])
        for row in rows:
            w.writerow(row)
    print("[apiproto] done: %d non-REST API endpoint(s) -> %s" % (len(rows), csv_path.name))
    return csv_path


def fix_grpc_suspects(results: dict, outdir) -> Optional[Path]:
    """Flag likely native-gRPC ports from nmap results. Discovery only."""
    outdir = Path(outdir)
    rows = flag_grpc_suspects(results)
    csv_path = outdir / "grpc_suspects.csv"
    with open(csv_path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["host", "port", "service", "reason"])
        for r in rows:
            w.writerow([r["host"], r["port"], r["service"], r["reason"]])
    if rows:
        print("[apiproto] flagged %d possible native-gRPC port(s) (FLAGGED, not probed)"
              % len(rows))
    return csv_path


def apiproto_findings(outdir: Path) -> List[dict]:
    outdir = Path(outdir)
    rows: List[dict] = []
    for fp in sorted(glob.glob(str(outdir / "apiproto_findings.csv"))):
        try:
            with open(fp, newline="", encoding="utf-8", errors="replace") as fh:
                r = csv.reader(fh)
                next(r, None)
                for row in r:
                    if len(row) >= 4:
                        rows.append({"protocol": row[0], "origin": row[1],
                                     "endpoint": row[2], "detail": row[3]})
        except OSError:
            continue
    return rows


def grpc_findings(outdir: Path) -> List[dict]:
    outdir = Path(outdir)
    rows: List[dict] = []
    for fp in sorted(glob.glob(str(outdir / "grpc_suspects.csv"))):
        try:
            with open(fp, newline="", encoding="utf-8", errors="replace") as fh:
                r = csv.reader(fh)
                next(r, None)
                for row in r:
                    if len(row) >= 4:
                        rows.append({"host": row[0], "port": row[1],
                                     "service": row[2], "reason": row[3]})
        except OSError:
            continue
    return rows
