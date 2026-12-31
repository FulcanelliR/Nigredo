# nigredo, a two-engine recon and active-scan orchestrator for authorized
# penetration testing.
# Copyright (C) 2026 Fulcanelli Rosetta
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, either version 3 of the License, or (at your option) any
# later version. It is distributed WITHOUT ANY WARRANTY; see the GNU AGPL for
# details <https://www.gnu.org/licenses/>.
"""Fuzz Host headers against in-scope web endpoints and write JSONL findings."""
from __future__ import annotations

import glob
import json
import socket
from pathlib import Path
from typing import List
from urllib.parse import urlparse

_DEFAULT_PORT = {"http": 80, "https": 443}


def _resolve_one(host: str) -> str:
    """Resolve a hostname to a single IP."""
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except OSError:
        return host
    v4 = [i[4][0] for i in infos if i[0] == socket.AF_INET]
    if v4:
        return v4[0]
    return infos[0][4][0] if infos else host


def _targets_from_pool(web_pool_file):
    """Distinct (ip, scheme, port) endpoints from the web pool file."""
    from .vhostfinder.scanner import Target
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
        host = pu.hostname
        scheme = (pu.scheme or "").lower()
        if not host or scheme not in _DEFAULT_PORT:
            continue
        port = pu.port or _DEFAULT_PORT[scheme]
        ip = _resolve_one(host)
        key = (ip, scheme, port)
        if key in seen:
            continue
        seen.add(key)
        out.append(Target(ip=ip, scheme=scheme, port=port))
    return out


def _read_names(path: Path) -> List[str]:
    try:
        return [ln.strip() for ln in Path(path).read_text(errors="replace").splitlines() if ln.strip()]
    except OSError:
        return []


def _candidate_hosts(outdir, web_pool_file, extra_wordlist: str = "") -> List[str]:
    """Candidate virtual-host names, deduplicated."""
    outdir = Path(outdir)
    names: List[str] = []
    seen = set()

    def _add(n: str):
        n = n.strip().lower().rstrip(".")
        if not n or n.startswith("#") or "/" in n or " " in n:
            return
        if n not in seen:
            seen.add(n)
            names.append(n)

    # hostnames from the web pool
    for u in _read_names(Path(web_pool_file)):
        pu = urlparse(u)
        if pu.hostname:
            _add(pu.hostname)
    # discovered subdomains
    for pat in ("subdomains_*.txt", "subfinder_*.txt", "*subdomains*.txt"):
        for f in sorted(glob.glob(str(outdir / pat))):
            for n in _read_names(Path(f)):
                _add(n)
    # optional operator wordlist
    if extra_wordlist and Path(extra_wordlist).is_file():
        for n in _read_names(Path(extra_wordlist)):
            _add(n)
    return names


def run_vhostfinder(tc, web_pool_file, outdir, command_log=None,
                    assume_yes: bool = False, dry_run: bool = False):
    """Fuzz Host headers against in-scope web endpoints; write findings JSONL."""
    outdir = Path(outdir)
    targets = _targets_from_pool(web_pool_file)
    hosts = _candidate_hosts(outdir, web_pool_file,
                             getattr(tc, "vhostfinder_wordlist", "") or "")

    threshold = float(getattr(tc, "vhostfinder_threshold", 0.9))
    concurrency = int(getattr(tc, "vhostfinder_concurrency", 10))
    rps = float(getattr(tc, "vhostfinder_rps", 0.0))
    timeout = float(getattr(tc, "vhostfinder_timeout", 10.0))
    http2 = bool(getattr(tc, "vhostfinder_http2", False))
    use_rdns = bool(getattr(tc, "vhostfinder_rdns", False))
    sni_mismatch = bool(getattr(tc, "vhostfinder_sni_mismatch", False))

    msg = ("[vhostfinder] %d candidate name(s) vs %d in-scope endpoint(s) "
           "(threshold=%.2f, http2=%s, rdns=%s)"
           % (len(hosts), len(targets), threshold, http2, use_rdns))
    print(msg)
    if command_log is not None:
        try:
            command_log.write("vhostfinder: %s\n" % msg)
        except Exception:  # noqa: BLE001
            pass

    if not targets:
        print("[vhostfinder] no in-scope web endpoints; nothing to do")
        return None
    if not hosts:
        print("[vhostfinder] no candidate vhost names (no subdomains/hostnames/wordlist); skipping")
        return None
    if dry_run:
        print("[vhostfinder] dry-run: would fuzz %d name(s) across %d endpoint(s)"
              % (len(hosts), len(targets)))
        return None

    from .vhostfinder.scanner import scan_target
    # optional reverse-DNS candidate sourcing
    if use_rdns:
        try:
            from .vhostfinder import rdns
            ips = [t.ip for t in targets]
            rdns_names = rdns.gather_rdns_candidates(ips, [])
            if rdns_names:
                before = len(hosts)
                hosts = rdns.merge_candidates(hosts, rdns_names)
                print("[vhostfinder] rDNS added %d candidate(s)" % (len(hosts) - before))
        except Exception as e:  # noqa: BLE001
            print("[vhostfinder] rDNS skipped: %s" % e)

    out_path = outdir / "vhostfinder_findings.jsonl"
    total = 0
    with open(out_path, "w", encoding="utf-8") as fh:
        def emit(finding):
            nonlocal total
            total += 1
            fh.write(json.dumps(finding.to_json_obj()) + "\n")
            fh.flush()

        def status(m):
            print("[vhostfinder] %s" % m)

        for target in targets:
            try:
                scan_target(
                    target, hosts, timeout=timeout, follow_redirects=False,
                    verify_tls=False, http2=http2, threshold=threshold,
                    concurrency=concurrency, rps=rps, sni_mismatch=sni_mismatch,
                    on_finding=emit, on_status=status)
            except Exception as e:  # noqa: BLE001
                print("[vhostfinder] %s://%s:%s failed: %s"
                      % (target.scheme, target.ip, target.port, e))
                continue
    print("[vhostfinder] done: %d vhost(s) across %d endpoint(s) -> %s"
          % (total, len(targets), out_path.name))
    return out_path


def vhostfinder_findings(outdir: Path) -> List[dict]:
    """Parse vhostfinder findings JSONL into report rows."""
    outdir = Path(outdir)
    rows: List[dict] = []
    for jf in sorted(glob.glob(str(outdir / "vhostfinder_*.jsonl"))):
        for line in _read_names(Path(jf)):
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            rows.append({
                "ip": rec.get("ip", ""),
                "host": rec.get("host", ""),
                "scheme": rec.get("scheme", ""),
                "port": rec.get("port", ""),
                "status": rec.get("status", ""),
                "content_length": rec.get("content_length", ""),
                "similarity": rec.get("similarity", ""),
                "negotiated_protocol": rec.get("negotiated_protocol", ""),
                "reason": rec.get("reason", ""),
            })
    rows.sort(key=lambda r: (str(r.get("host")), str(r.get("ip"))))
    return rows
