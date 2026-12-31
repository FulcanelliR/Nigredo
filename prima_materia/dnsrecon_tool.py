"""dnsrecon runner and output cleaner."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

_FIELDS_BY_TYPE = {
    "SOA":   ["mname", "address"],
    "NS":    ["target", "address"],
    "A":     ["name", "address"],
    "AAAA":  ["name", "address"],
    "MX":    ["exchange", "address", "preference"],
    "TXT":   ["name", "strings"],
    "SPF":   ["strings"],
    "SRV":   ["name", "target", "address", "port", "priority", "weight"],
    "CNAME": ["name", "target"],
    "PTR":   ["name", "address"],
}
_DISPLAY_ORDER = ["SOA", "NS", "MX", "A", "AAAA", "CNAME", "SRV", "TXT", "SPF", "PTR"]

# Modern RR types that dnsrecon's `-t std` does not query.
_MODERN_EXTRA_TYPES = [
    "HTTPS", "SVCB",
    "CAA",
    "SSHFP",
    "DS", "CDS", "CDNSKEY", "CSYNC", "ZONEMD", "NSEC3PARAM",
    "NAPTR",
    "LOC",
    "URI",
    "DNAME",
    "CERT",
    "IPSECKEY",
    "DHCID",
    "HINFO",
    "KX",
    "EUI48", "EUI64",
]

def run_dnsrecon(domain: str, outdir: Path, command_log: Path,
                 dry_run: bool = False, lifetime: float = 10.0,
                 threads: int = 8, timeout: float = 120.0) -> Path | None:
    """Run dnsrecon -t std,axfr -j on one domain and return the JSON path."""
    safe = domain.replace("/", "_")
    json_out = outdir / f"dnsrecon_{safe}.json"
    cmd = ["dnsrecon", "-d", domain, "-t", "std,axfr",
           "--lifetime", str(lifetime), "--threads", str(threads),
           "-j", str(json_out)]
    with open(command_log, "a") as log:
        log.write(" ".join(cmd) + "\n")
    if dry_run:
        print("[dry-run]", " ".join(cmd))
        return json_out
    try:
        subprocess.run(cmd, check=False, timeout=timeout)
    except subprocess.TimeoutExpired:
        print(f"[dnsrecon] {domain}: timed out after {timeout}s "
              f"(likely an AXFR stall), keeping any partial JSON")
    return json_out if json_out.exists() else None

_NON_RECORD_TYPES = {"scaninfo", "scan_info", "info"}

def _records_from_json(json_path: Path) -> list[dict]:
    try:
        data = json.loads(json_path.read_text())
    except (json.JSONDecodeError, FileNotFoundError):
        return []
    if not isinstance(data, list):
        return []
    return [
        r for r in data
        if isinstance(r, dict)
        and r.get("type")
        and str(r["type"]).lower() not in _NON_RECORD_TYPES
    ]

def _fmt_value(rec: dict, field: str) -> str:
    val = rec.get(field, "")
    if isinstance(val, list):
        return " ".join(str(v) for v in val)
    return str(val)

def process_domain(domain: str, outdir: Path, command_log: Path,
                   dry_run: bool = False, lifetime: float = 10.0,
                   extra_records: bool = True) -> str:
    """Run dnsrecon on one domain, write a cleaned report, and return its text."""
    json_out = run_dnsrecon(domain, outdir, command_log, dry_run=dry_run,
                            lifetime=lifetime)
    if dry_run or json_out is None:
        return ""
    report = purify_report(domain, json_out)
    if extra_records:
        report += render_modern_records(query_modern_records(domain, lifetime))
    safe = domain.replace("/", "_")
    (outdir / f"dnsrecon_{safe}.txt").write_text(report)
    return report

def purify_report(domain: str, json_path: Path) -> str:
    """Parse the dnsrecon JSON and render a clean, grouped, per-type report."""
    records = _records_from_json(json_path)
    lines: list[str] = []
    lines.append(f"=== DNS records for {domain} ===")

    if not records:
        lines.append("  (no records parsed, see raw JSON / check resolution)")
        return "\n".join(lines) + "\n"

    by_type: dict[str, list[dict]] = {}
    for r in records:
        by_type.setdefault(r["type"].upper(), []).append(r)

    axfr_hit = any(r.get("zone_transfer") or r.get("type", "").upper() == "AXFR"
                   for r in records)

    shown_types = [t for t in _DISPLAY_ORDER if t in by_type]
    shown_types += [t for t in by_type if t not in _DISPLAY_ORDER]

    for rtype in shown_types:
        recs = by_type[rtype]
        lines.append(f"\n  [{rtype}]  ({len(recs)})")
        fields = _FIELDS_BY_TYPE.get(rtype)
        for r in recs:
            if fields:
                parts = [f"{f}={_fmt_value(r, f)}" for f in fields
                         if r.get(f) not in (None, "", [])]
            else:
                parts = [f"{k}={_fmt_value(r, k)}" for k in r
                         if k != "type" and r.get(k) not in (None, "", [])]
            lines.append("    " + "  ".join(parts))

    lines.append("")
    lines.append(f"  Zone transfer (AXFR): "
                 + ("SUCCEEDED, records above include zone data" if axfr_hit
                    else "not available / refused"))
    return "\n".join(lines) + "\n"


def query_modern_records(domain: str, lifetime: float = 10.0) -> list[dict]:
    """Query, via dnspython, the modern RR types dnsrecon's `-t std` omits."""
    try:
        import dns.resolver
    except Exception:                            # noqa: BLE001
        return []
    r = dns.resolver.Resolver()
    r.lifetime = lifetime
    out: list[dict] = []
    for rtype in _MODERN_EXTRA_TYPES:
        try:
            answers = r.resolve(domain, rtype)
        except Exception:                        # noqa: BLE001
            continue
        for rd in answers:
            out.append({"type": rtype, "name": domain, "data": str(rd)})
    return out


def render_modern_records(records: list[dict]) -> str:
    """Render the modern-records sweep as an appended report section."""
    if not records:
        return ""
    by_type: dict[str, list[dict]] = {}
    for rec in records:
        by_type.setdefault(rec["type"], []).append(rec)
    lines = ["", "  === Modern / extra records "
             "(dnspython sweep of types dnsrecon -t std omits) ==="]
    for rtype in sorted(by_type):
        recs = by_type[rtype]
        lines.append(f"\n  [{rtype}]  ({len(recs)})")
        for rec in recs:
            lines.append(f"    name={rec.get('name', '')}  data={rec.get('data', '')}")
    return "\n".join(lines) + "\n"
