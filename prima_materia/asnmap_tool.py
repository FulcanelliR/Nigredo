# nigredo, a two-engine recon and active-scan orchestrator for authorized
# penetration testing.
# Copyright (C) 2026 Fulcanelli Rosetta
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, either version 3 of the License, or (at your option) any
# later version. It is distributed WITHOUT ANY WARRANTY; see the GNU AGPL for
# details <https://www.gnu.org/licenses/>.
"""Map a target domain to its ASN(s) and announced netblocks."""
from __future__ import annotations

import bisect
import csv
import gzip
import ipaddress
import json
import shutil
import socket
import subprocess
from pathlib import Path
from typing import List, Optional, Tuple

IPTOASN_V4_URL = "https://iptoasn.com/data/ip2asn-v4.tsv.gz"


# Pure cores (stdlib, offline-testable)
def solve_iptoasn_line(line: str) -> Optional[Tuple[int, int, int, str, str]]:
    """One ip2asn row -> (start_int, end_int, asn, country, description)."""
    parts = line.rstrip("\n").split("\t")
    if len(parts) < 5:
        return None
    try:
        start = int(ipaddress.ip_address(parts[0].strip()))
        end = int(ipaddress.ip_address(parts[1].strip()))
        asn = int(parts[2].strip())
    except ValueError:
        return None
    if asn == 0:
        return None
    return (start, end, asn, parts[3].strip(), parts[4].strip())


def imbibe_dataset(text_lines) -> List[Tuple[int, int, int, str, str]]:
    """Parse ip2asn rows into a list sorted by range start (for bisect)."""
    rows = []
    for line in text_lines:
        r = solve_iptoasn_line(line)
        if r:
            rows.append(r)
    rows.sort(key=lambda r: r[0])
    return rows


def asn_for_ip(ip: str, rows: List[Tuple[int, int, int, str, str]]) -> Optional[Tuple[int, str]]:
    """The (asn, description) whose range contains `ip`, or None. rows sorted."""
    try:
        val = int(ipaddress.ip_address(ip))
    except ValueError:
        return None
    starts = [r[0] for r in rows]
    i = bisect.bisect_right(starts, val) - 1
    if 0 <= i < len(rows):
        start, end, asn, _country, desc = rows[i]
        if start <= val <= end:
            return (asn, desc)
    return None


def prefixes_for_asn(asn: int, rows: List[Tuple[int, int, int, str, str]]) -> List[Tuple[int, int]]:
    """All (start_int, end_int) ranges announced by `asn`."""
    return [(r[0], r[1]) for r in rows if r[2] == asn]


def ranges_to_cidrs(start_int: int, end_int: int) -> List[str]:
    """Minimal CIDR cover of an inclusive integer IPv4 range (stdlib)."""
    try:
        a = ipaddress.IPv4Address(start_int)
        b = ipaddress.IPv4Address(end_int)
    except (ipaddress.AddressValueError, ValueError):
        return []
    return [str(net) for net in ipaddress.summarize_address_range(a, b)]


def netblocks_for_ips(ips: List[str], rows) -> List[dict]:
    """For each resolved IP, the ASN and its announced CIDRs. Deduped by ASN."""
    out, seen_asn = [], set()
    for ip in ips:
        hit = asn_for_ip(ip, rows)
        if not hit:
            continue
        asn, desc = hit
        if asn in seen_asn:
            continue
        seen_asn.add(asn)
        cidrs: List[str] = []
        for (s, e) in prefixes_for_asn(asn, rows):
            cidrs.extend(ranges_to_cidrs(s, e))
        out.append({"asn": asn, "as_name": desc, "cidrs": sorted(set(cidrs)),
                    "seed_ip": ip})
    return out


# IO / network
def _resolve(domain: str) -> List[str]:
    ips = set()
    try:
        for fam, _, _, _, sa in socket.getaddrinfo(domain, None, socket.AF_INET):
            ips.add(sa[0])
    except (socket.gaierror, OSError):
        pass
    return sorted(ips)


def _ensure_dataset(outdir: Path, configured_path: str = "") -> Optional[Path]:
    """Return a path to the ip2asn-v4 TSV, or None on failure."""
    if configured_path and Path(configured_path).is_file():
        return Path(configured_path)
    cache = Path(outdir).parent / "iptoasn_v4.tsv"
    if cache.is_file() and cache.stat().st_size > 0:
        return cache
    try:
        import urllib.request
        req = urllib.request.Request(IPTOASN_V4_URL, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"})
        with urllib.request.urlopen(req, timeout=60) as resp:
            raw = resp.read()
        text = gzip.decompress(raw).decode("utf-8", "replace")
        cache.write_text(text, encoding="utf-8")
        return cache
    except Exception:  # noqa: BLE001
        return None


def _asnmap_binary(domain: str, command_log=None) -> Optional[List[dict]]:
    """Use projectdiscovery/asnmap if the binary is on PATH, else None."""
    if shutil.which("asnmap") is None:
        return None
    try:
        proc = subprocess.run(["asnmap", "-d", domain, "-silent", "-json"],
                              capture_output=True, text=True, errors="replace",
                              timeout=120)
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    out = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        rng = obj.get("as_range") or []
        out.append({"asn": obj.get("as_number", ""), "as_name": obj.get("as_name", ""),
                    "cidrs": rng if isinstance(rng, list) else [rng], "seed_ip": ""})
    return out or None


def _cdncheck_filter(cidrs: List[str]) -> Tuple[List[str], bool]:
    """Drop CDN/WAF/cloud CIDRs with cdncheck if present. Returns (kept, used)."""
    if not cidrs or shutil.which("cdncheck") is None:
        return cidrs, False
    try:
        proc = subprocess.run(["cdncheck", "-silent", "-e"],
                              input="\n".join(cidrs) + "\n",
                              capture_output=True, text=True, errors="replace",
                              timeout=60)
    except (OSError, subprocess.SubprocessError):
        return cidrs, False
    if proc.returncode != 0:
        return cidrs, False
    kept = [l.strip() for l in proc.stdout.splitlines() if l.strip()]
    return kept, True


# Pure CDN / WAF edge provider AS-name tokens
_CDN_ASNAME_TOKENS = (
    "cloudflare", "akamai", "fastly", "incapsula", "imperva", "sucuri",
    "stackpath", "cdn77", "bunny", "edgecast", "limelight", "cloudfront",
    "section.io", "fortiweb cloud", "ddos-guard", "qrator", "g-core",
)


def is_cdn_asname(as_name: str) -> bool:
    """True if the AS name belongs to a pure CDN/WAF edge provider."""
    n = (as_name or "").lower()
    return any(tok in n for tok in _CDN_ASNAME_TOKENS)


def collapse_cdn_blocks(blocks: List[dict], *, min_cidrs: int = 64) -> Tuple[List[dict], int]:
    """Collapse large CDN/WAF edge blocks into a single flagged summary."""
    out: List[dict] = []
    suppressed = 0
    for b in blocks:
        cidrs = b.get("cidrs") or []
        if is_cdn_asname(b.get("as_name", "")) and len(cidrs) > min_cidrs:
            nb = dict(b)
            nb["cdn_suppressed"] = len(cidrs)
            nb["cidrs"] = []
            out.append(nb)
            suppressed += 1
        else:
            out.append(b)
    return out, suppressed


def process_domain(domain: str, outdir, command_log=None, *, dry_run: bool = False,
                   iptoasn_dataset: str = "", drop_cdn: bool = True) -> Optional[Path]:
    """Record the ASN(s) and announced netblock(s) for `domain`."""
    outdir = Path(outdir)
    safe = domain.replace("/", "_")
    if dry_run:
        print("[asnmap] dry-run: would resolve %s and look up its ASN netblocks" % domain)
        return None

    blocks = _asnmap_binary(domain, command_log)
    source = "asnmap"
    if not blocks:
        source = "iptoasn (keyless)"
        ips = _resolve(domain)
        if not ips:
            print("[asnmap] %s did not resolve to an IPv4 address; nothing to look up" % domain)
            return None
        ds = _ensure_dataset(outdir, iptoasn_dataset)
        if ds is None:
            print("[asnmap] no PDCP-keyed asnmap and the iptoasn dataset could not "
                  "be obtained (no network / no configured path); skipping")
            return None
        rows = imbibe_dataset(ds.read_text(encoding="utf-8", errors="replace").splitlines())
        blocks = netblocks_for_ips(ips, rows)

    cdn_used = False
    if drop_cdn:
        for b in blocks:
            b["cidrs"], used = _cdncheck_filter(b["cidrs"])
            cdn_used = cdn_used or used

    blocks, _n_cdn_collapsed = collapse_cdn_blocks(blocks)

    total = sum(len(b["cidrs"]) for b in blocks)
    suppressed = sum(b.get("cdn_suppressed", 0) for b in blocks)
    note = ("DISCOVERED, NOT SCANNED. Clear with the client before any active "
            "scan." + (" CDN/WAF ranges dropped via cdncheck." if cdn_used else "")
            + (" %d CDN/WAF netblock(s) suppressed as shared edge infrastructure "
               "(CDN-owned, not the client's)." % suppressed if suppressed else ""))
    msg = ("[asnmap] %s: %d ASN(s), %d netblock(s) via %s%s. %s"
           % (domain, len(blocks), total, source,
              (" (+%d CDN netblock(s) suppressed)" % suppressed) if suppressed else "",
              note))
    print(msg)
    if command_log is not None:
        try:
            command_log.write("asnmap: %s\n" % msg)
        except Exception:  # noqa: BLE001
            pass

    (outdir / ("asn_netblocks_%s.json" % safe)).write_text(
        json.dumps({"domain": domain, "source": source, "blocks": blocks,
                    "note": note}, indent=2), encoding="utf-8")
    csv_path = outdir / ("asn_netblocks_%s.csv" % safe)
    with open(csv_path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["domain", "asn", "as_name", "cidr", "source", "note"])
        for b in blocks:
            if b.get("cdn_suppressed"):
                w.writerow([domain, b["asn"], b["as_name"],
                            "(CDN/WAF edge: %d netblock(s) suppressed)" % b["cdn_suppressed"],
                            source, "CDN-owned, not client; not recorded for scanning"])
                continue
            for cidr in b["cidrs"]:
                w.writerow([domain, b["asn"], b["as_name"], cidr, source,
                            "discovered-not-scanned"])
    return csv_path


def asn_findings(outdir: Path) -> List[dict]:
    """Rows for the report sheet, from asn_netblocks_*.csv (stdlib)."""
    outdir = Path(outdir)
    rows: List[dict] = []
    import glob as _glob
    for fp in sorted(_glob.glob(str(outdir / "asn_netblocks_*.csv"))):
        try:
            with open(fp, newline="", encoding="utf-8", errors="replace") as fh:
                r = csv.reader(fh)
                next(r, None)
                for row in r:
                    if len(row) >= 6:
                        rows.append({"domain": row[0], "asn": row[1],
                                     "as_name": row[2], "cidr": row[3],
                                     "source": row[4], "note": row[5]})
        except OSError:
            continue
    return rows
