# nigredo, a two-engine recon and active-scan orchestrator for authorized
# penetration testing.
# Copyright (C) 2026 Fulcanelli Rosetta
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, either version 3 of the License, or (at your option) any
# later version. It is distributed WITHOUT ANY WARRANTY; see the GNU AGPL for
# details <https://www.gnu.org/licenses/>.
"""origin: find candidate WAF/CDN origin IPs for a domain, keyless."""
from __future__ import annotations

import csv
import ipaddress
import json
import shutil
import socket
import subprocess
from pathlib import Path
from typing import List, Optional, Set

_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
_HTTP_TIMEOUT = 15.0


def solve_crtsh_names(json_text: str, domain: str = "") -> List[str]:
    """Hostnames from a crt.sh JSON response, optionally restricted to domain."""
    names: Set[str] = set()
    try:
        data = json.loads(json_text)
    except (json.JSONDecodeError, ValueError):
        return []
    if not isinstance(data, list):
        return []
    for rec in data:
        if not isinstance(rec, dict):
            continue
        for field in ("name_value", "common_name"):
            val = rec.get(field) or ""
            for raw in str(val).split("\n"):
                n = raw.strip().lower().lstrip("*.").rstrip(".")
                if not n or " " in n:
                    continue
                if domain and not (n == domain or n.endswith("." + domain)):
                    continue
                names.add(n)
    return sorted(names)


def is_public_ipv4(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.version == 4 and not (a.is_private or a.is_loopback or a.is_reserved
                                   or a.is_multicast or a.is_link_local)


def solve_securitytrails_history(json_text: str) -> List[tuple]:
    """Historical A records from SecurityTrails as [(ip, first_seen, last_seen), ...]."""
    out: List[tuple] = []
    try:
        data = json.loads(json_text)
    except (json.JSONDecodeError, ValueError):
        return out
    recs = data.get("records") if isinstance(data, dict) else None
    for rec in recs or []:
        if not isinstance(rec, dict):
            continue
        first = str(rec.get("first_seen") or rec.get("first") or "")
        last = str(rec.get("last_seen") or rec.get("last") or "")
        for v in rec.get("values") or []:
            ip = ((v.get("ip") or v.get("value") or "") if isinstance(v, dict)
                  else str(v)).strip()
            if ip:
                out.append((ip, first, last))
    return out


def solve_virustotal_resolutions(json_text: str) -> List[str]:
    """Historical IPs from VirusTotal /api/v3/domains/{d}/resolutions (passive DNS)."""
    out: List[str] = []
    try:
        data = json.loads(json_text)
    except (json.JSONDecodeError, ValueError):
        return out
    for rec in (data.get("data") if isinstance(data, dict) else None) or []:
        attr = rec.get("attributes") if isinstance(rec, dict) else None
        ip = ((attr or {}).get("ip_address") or "").strip()
        if ip:
            out.append(ip)
    return out


def solve_wayback_hosts(json_text: str, domain: str = "") -> List[str]:
    """Hostnames from a Wayback CDX JSON response, restricted to domain."""
    import urllib.parse
    hosts: Set[str] = set()
    try:
        data = json.loads(json_text)
    except (json.JSONDecodeError, ValueError):
        return []
    if not isinstance(data, list) or not data:
        return []
    rows = data[1:] if isinstance(data[0], list) else data
    for row in rows:
        url = (row[0] if isinstance(row, list) and row
               else row if isinstance(row, str) else "")
        host = (urllib.parse.urlsplit(url if "://" in url else "http://" + url).hostname
                or "").lower().strip(".")
        if not host:
            continue
        if domain and not (host == domain or host.endswith("." + domain)):
            continue
        hosts.add(host)
    return sorted(hosts)


def _in_any_cidr(ip: str, nets) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for net in nets or []:
        try:
            if a in net:
                return True
        except TypeError:
            continue
    return False


def _http_get(url: str, timeout: float = _HTTP_TIMEOUT) -> str:
    import urllib.request
    req = urllib.request.Request(url, headers={"User-Agent": _UA,
                                               "Accept": "application/json, */*"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read(4194304).decode("utf-8", "replace")
    except Exception:  # noqa: BLE001
        return ""


def _resolve(host: str) -> List[str]:
    out = set()
    try:
        for _, _, _, _, sa in socket.getaddrinfo(host, None, socket.AF_INET):
            if is_public_ipv4(sa[0]):
                out.add(sa[0])
    except (socket.gaierror, OSError):
        pass
    return sorted(out)


def _internetdb(ip: str) -> dict:
    txt = _http_get("https://internetdb.shodan.io/%s" % ip, timeout=10.0)
    if not txt:
        return {}
    try:
        d = json.loads(txt)
        return d if isinstance(d, dict) else {}
    except (json.JSONDecodeError, ValueError):
        return {}


def _securitytrails_history_a(domain: str, api_key: str, timeout: float = _HTTP_TIMEOUT):
    """SecurityTrails historical A records; empty key skips."""
    if not api_key:
        return []
    import urllib.request
    req = urllib.request.Request(
        "https://api.securitytrails.com/v1/history/%s/dns/a" % domain,
        headers={"APIKEY": api_key, "Accept": "application/json", "User-Agent": _UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return solve_securitytrails_history(resp.read(4194304).decode("utf-8", "replace"))
    except Exception:  # noqa: BLE001
        return []


def _virustotal_resolutions(domain: str, api_key: str, timeout: float = _HTTP_TIMEOUT):
    """VirusTotal passive-DNS resolutions; empty key skips."""
    if not api_key:
        return []
    import urllib.request
    req = urllib.request.Request(
        "https://www.virustotal.com/api/v3/domains/%s/resolutions?limit=40" % domain,
        headers={"x-apikey": api_key, "Accept": "application/json", "User-Agent": _UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return solve_virustotal_resolutions(resp.read(4194304).decode("utf-8", "replace"))
    except Exception:  # noqa: BLE001
        return []


def _wayback_hosts(domain: str, timeout: float = _HTTP_TIMEOUT) -> List[str]:
    """Wayback Machine CDX host extraction, keyless."""
    url = ("http://web.archive.org/cdx/search/cdx?url=%s&matchType=domain"
           "&output=json&fl=original&collapse=urlkey&limit=5000" % domain)
    return solve_wayback_hosts(_http_get(url, timeout), domain)[:200]


_CF_CACHE = {"nets": None}


def _cloudflare_nets():
    """Cloudflare IPv4 ranges, keyless and cached once per process."""
    if _CF_CACHE["nets"] is not None:
        return _CF_CACHE["nets"]
    nets = []
    for line in (_http_get("https://www.cloudflare.com/ips-v4", timeout=10.0) or "").splitlines():
        try:
            nets.append(ipaddress.ip_network(line.strip()))
        except ValueError:
            continue
    _CF_CACHE["nets"] = nets
    return nets


def _curl_validate(host: str, ip: str, timeout: float = 12.0) -> Optional[int]:
    """GET https://host with host pinned to ip via curl --resolve; returns status or None."""
    if shutil.which("curl") is None:
        return None
    try:
        proc = subprocess.run(
            ["curl", "-sk", "-o", "/dev/null", "-w", "%{http_code}",
             "--max-time", str(int(timeout)),
             "--resolve", "%s:443:%s" % (host, ip), "https://%s/" % host],
            capture_output=True, text=True, errors="replace", timeout=timeout + 5)
    except (OSError, subprocess.SubprocessError):
        return None
    code = (proc.stdout or "").strip()
    try:
        return int(code)
    except ValueError:
        return None


def process_domain(domain: str, outdir, command_log=None, *, dry_run: bool = False,
                   validate: bool = False, max_candidates: int = 40,
                   securitytrails_key: str = "", virustotal_key: str = "") -> Optional[Path]:
    """Record candidate origin IPs for a domain; writes CSV/JSON, returns the CSV path."""
    outdir = Path(outdir)
    safe = domain.replace("/", "_")
    if dry_run:
        print("[origin] dry-run: would query crt.sh + InternetDB for %s" % domain)
        return None

    front = set(_resolve(domain))
    cf_nets = _cloudflare_nets()
    names = set(solve_crtsh_names(
        _http_get("https://crt.sh/?q=%%25.%s&output=json" % domain), domain))
    names.update(_wayback_hosts(domain))
    cand_ips: dict = {}
    for name in sorted(names):
        for ip in _resolve(name):
            if ip in front:
                continue
            cand_ips.setdefault(ip, set()).add(name)
            if len(cand_ips) >= max_candidates:
                break
        if len(cand_ips) >= max_candidates:
            break
    st_hist = _securitytrails_history_a(domain, securitytrails_key)
    if securitytrails_key:
        print("[origin] securitytrails A-history: 1 credit, %d record(s)" % len(st_hist))
    for ip, first, last in st_hist:
        if ip in front or not is_public_ipv4(ip) or _in_any_cidr(ip, cf_nets):
            continue
        span = ("%s..%s" % (first, last)).strip(".")
        cand_ips.setdefault(ip, set()).add("securitytrails A-history %s" % span)
    for ip in _virustotal_resolutions(domain, virustotal_key):
        if ip in front or not is_public_ipv4(ip) or _in_any_cidr(ip, cf_nets):
            continue
        cand_ips.setdefault(ip, set()).add("virustotal passive-DNS")
    cand_ips = dict(sorted(cand_ips.items())[:max_candidates])

    rows = []
    for ip, srcs in sorted(cand_ips.items()):
        idb = _internetdb(ip)
        status = _curl_validate(domain, ip) if validate else None
        rows.append({
            "domain": domain, "candidate_ip": ip,
            "from_cert_names": sorted(srcs),
            "internetdb_ports": idb.get("ports", []),
            "internetdb_hostnames": idb.get("hostnames", []),
            "validated_http_status": status,
            "note": "discovered-not-scanned",
        })

    msg = ("[origin] %s: %d cert name(s), %d candidate origin IP(s) "
           "(front=%d). DISCOVERED, NOT SCANNED."
           % (domain, len(names), len(rows), len(front)))
    print(msg)
    if command_log is not None:
        try:
            command_log.write("origin: %s\n" % msg)
        except Exception:  # noqa: BLE001
            pass

    (outdir / ("origin_candidates_%s.json" % safe)).write_text(
        json.dumps({"domain": domain, "front_ips": sorted(front),
                    "candidates": rows}, indent=2), encoding="utf-8")
    csv_path = outdir / ("origin_candidates_%s.csv" % safe)
    with open(csv_path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["domain", "candidate_ip", "from_cert_names",
                    "internetdb_ports", "internetdb_hostnames",
                    "validated_http_status", "note"])
        for r in rows:
            w.writerow([r["domain"], r["candidate_ip"],
                        ", ".join(r["from_cert_names"]),
                        ", ".join(str(p) for p in r["internetdb_ports"]),
                        ", ".join(r["internetdb_hostnames"]),
                        r["validated_http_status"] if r["validated_http_status"] is not None else "",
                        r["note"]])
    return csv_path


def origin_findings(outdir: Path) -> List[dict]:
    """Rows for the report sheet, from origin_candidates_*.csv."""
    outdir = Path(outdir)
    rows: List[dict] = []
    import glob as _glob
    for fp in sorted(_glob.glob(str(outdir / "origin_candidates_*.csv"))):
        try:
            with open(fp, newline="", encoding="utf-8", errors="replace") as fh:
                r = csv.reader(fh)
                next(r, None)
                for row in r:
                    if len(row) >= 7:
                        rows.append({"domain": row[0], "candidate_ip": row[1],
                                     "from_cert_names": row[2],
                                     "internetdb_ports": row[3],
                                     "internetdb_hostnames": row[4],
                                     "validated_http_status": row[5],
                                     "note": row[6]})
        except OSError:
            continue
    return rows
