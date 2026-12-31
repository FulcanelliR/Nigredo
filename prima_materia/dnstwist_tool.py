"""dnstwist runner and output cleaner."""
from __future__ import annotations

import json
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path

@dataclass
class TwistHit:
    fuzzer: str = ""
    domain: str = ""
    registrar: str = ""
    dns_ns: list[str] = field(default_factory=list)
    is_original: bool = False
    ns_backfilled: bool = False
    ns_dead: bool = False
    registrar_backfilled: bool = False
    registrar_dead: bool = False

def _get(rec: dict, *keys) -> object:
    """Return the first present key's value (handles dns_a vs dns-a naming)."""
    for k in keys:
        if k in rec and rec[k]:
            return rec[k]
    return None

def _as_list(val) -> list[str]:
    if val is None:
        return []
    if isinstance(val, list):
        return [str(v) for v in val]
    return [str(val)]

def run_dnstwist(domain: str, outdir: Path, command_log: Path,
                 whois: bool = True, threads: int = 20,
                 whois_threads: int = 1, nameservers: str = "",
                 whois_timeout: int = 900, dry_run: bool = False) -> Path | None:
    """Run dnstwist --registered --format json on one domain and return JSON path."""
    safe = domain.replace("/", "_")
    json_out = outdir / f"dnstwist_{safe}.json"
    effective_threads = whois_threads if whois else threads
    cmd = ["dnstwist", "--registered", "--format", "json",
           "--threads", str(effective_threads)]
    if whois:
        cmd.append("--whois")
    if nameservers:
        cmd += ["--nameservers", nameservers]
    cmd += ["--output", str(json_out), domain]

    with open(command_log, "a") as log:
        log.write(" ".join(cmd) + "\n")
    if dry_run:
        print("[dry-run]", " ".join(cmd))
        return json_out
    try:
        subprocess.run(cmd, check=False, timeout=whois_timeout)
    except subprocess.TimeoutExpired:
        print(f"[dnstwist] WHOIS phase exceeded {whois_timeout}s, moving on "
              f"(partial results kept). Lower --whois load or disable whois to speed up.")
    return json_out if json_out.exists() else None

def _ns_sort_key(name: str):
    """Natural sort key splitting into text and numeric chunks."""
    import re
    return [int(c) if c.isdigit() else c
            for c in re.split(r"(\d+)", name)]

def _sort_ns(ns_list: list[str]) -> list[str]:
    """Lowercase and natural-sort NS records, dropping error markers and IPs."""
    import re
    ip_re = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
    cleaned = []
    for n in ns_list:
        if not n or not n.strip():
            continue
        v = n.strip().lower().rstrip(".")
        if v.startswith("!"):
            continue
        if ip_re.match(v) or ":" in v and not v.replace(":", "").isalpha():
            if ip_re.match(v) or re.match(r"^[0-9a-f:]+$", v):
                continue
        cleaned.append(v)
    return sorted(set(cleaned), key=_ns_sort_key)

def _clean_registrar(value: str) -> str:
    """Return a clean registrar string, or '' if it's an error marker or junk."""
    v = (value or "").strip()
    if not v or v.startswith("!"):
        return ""
    import re
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", v) or re.match(r"^[0-9a-f:]+$", v.lower()):
        return ""
    return v

def solve_hits(domain: str, json_path: Path) -> list[TwistHit]:
    try:
        data = json.loads(json_path.read_text())
    except (json.JSONDecodeError, FileNotFoundError):
        return []
    if not isinstance(data, list):
        return []

    hits: list[TwistHit] = []
    for rec in data:
        if not isinstance(rec, dict):
            continue
        name = _get(rec, "domain", "domain-name")
        if not name:
            continue
        fuzzer = str(_get(rec, "fuzzer") or "")
        is_original = fuzzer.lower() in ("*original", "original")
        hits.append(TwistHit(
            fuzzer=fuzzer,
            domain=str(name),
            registrar=_clean_registrar(_get(rec, "whois_registrar", "whois-registrar")),
            dns_ns=_sort_ns(_as_list(_get(rec, "dns_ns", "dns-ns"))),
            is_original=is_original,
        ))

    originals = [h for h in hits if h.is_original]
    rest = sorted((h for h in hits if not h.is_original),
                  key=lambda h: (h.fuzzer.lower(), h.domain.lower()))
    return originals + rest

def fix_csv(domain: str, hits: list[TwistHit], csv_path: Path) -> None:
    """Write the cleaned fields to CSV: type, domain, registrar, ns_records."""
    import csv
    with open(csv_path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["type", "domain", "registrar", "ns_records"])
        for h in hits:
            rtype = "original" if h.is_original else h.fuzzer
            writer.writerow([
                rtype,
                h.domain,
                h.registrar,
                "; ".join(h.dns_ns),
            ])

def purify_report(domain: str, hits: list[TwistHit]) -> str:
    lines = [f"=== Registered look-alike domains for {domain} ==="]
    if not hits:
        lines.append("  (no registered permutations found)")
        return "\n".join(lines) + "\n"

    rows = []
    for h in hits:
        rtype = "original" if h.is_original else h.fuzzer
        rows.append([
            rtype,
            h.domain,
            h.registrar or "-",
            ", ".join(h.dns_ns) if h.dns_ns else "-",
        ])

    headers = ["TYPE", "DOMAIN", "REGISTRAR", "NS RECORDS"]
    widths = [len(headers[i]) for i in range(4)]
    for r in rows:
        for i in range(3):
            widths[i] = max(widths[i], len(r[i]))
    widths[3] = max(widths[3], len(headers[3]))

    def fmt(cols: list[str]) -> str:
        return "  ".join(
            cols[i].ljust(widths[i]) if i < 3 else cols[i]
            for i in range(4)
        )

    lines.append("")
    lines.append("  " + fmt(headers))
    lines.append("  " + fmt(["-" * widths[i] for i in range(3)] + ["-" * widths[3]]))
    for r in rows:
        lines.append("  " + fmt(r))
    lines.append("")
    return "\n".join(lines) + "\n"

def _needs_backfill(values: list[str]) -> bool:
    """True if a field is empty or holds a dnstwist error marker."""
    if not values:
        return True
    real = [v for v in values if v and v.strip() and not v.strip().startswith("!")]
    return len(real) == 0

def _backfill_ns(domain: str, timeout: int = 5) -> list[str]:
    """Re-query a domain's NS records via dnspython, dig, then nslookup."""
    try:
        import dns.resolver  # type: ignore
        r = dns.resolver.Resolver()
        r.lifetime = timeout
        r.timeout = timeout
        ans = r.resolve(domain, "NS")
        out = [str(rr.target).rstrip(".").lower() for rr in ans]
        if out:
            return out
    except Exception:  # noqa: BLE001
        pass
    dig = shutil.which("dig")
    if dig:
        try:
            p = subprocess.run([dig, "NS", domain, "+short"],
                               capture_output=True, text=True, errors="replace", timeout=timeout + 2)
            out = [l.strip().rstrip(".").lower() for l in p.stdout.splitlines()
                   if l.strip() and not l.strip().startswith(";")]
            out = [x for x in out if "." in x and not x[0].isdigit()]
            if out:
                return out
        except (OSError, subprocess.SubprocessError):
            pass
    ns = shutil.which("nslookup")
    if ns:
        try:
            p = subprocess.run([ns, "-type=NS", domain],
                               capture_output=True, text=True, errors="replace", timeout=timeout + 2)
            out = []
            for line in p.stdout.splitlines():
                if "nameserver" in line.lower() and "=" in line:
                    val = line.split("=", 1)[1].strip().rstrip(".").lower()
                    if val:
                        out.append(val)
            if out:
                return out
        except (OSError, subprocess.SubprocessError):
            pass
    return []

def _backfill_registrar(domain: str, timeout: int = 10) -> str:
    """Re-query a domain's registrar via RDAP, python-whois, then the whois CLI."""
    try:
        import urllib.request as _u
        import json as _json
        req = _u.Request(f"https://rdap.org/domain/{domain}",
                         headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"})
        with _u.urlopen(req, timeout=timeout) as resp:
            data = _json.loads(resp.read().decode("utf-8", "replace"))
        for ent in data.get("entities", []):
            roles = ent.get("roles", [])
            if "registrar" in roles:
                vcard = ent.get("vcardArray", [])
                if len(vcard) > 1:
                    for field in vcard[1]:
                        if len(field) >= 4 and field[0] == "fn":
                            reg = _clean_registrar(str(field[3] or ""))
                            if reg:
                                return reg
                pid = ent.get("publicIds", [])
                for p in pid:
                    if p.get("type", "").lower().startswith("iana"):
                        pass
    except Exception:  # noqa: BLE001
        pass

    def _py_whois():
        import whois as _whois  # type: ignore
        w = _whois.whois(domain)
        reg = w.get("registrar") if isinstance(w, dict) else getattr(w, "registrar", None)
        if isinstance(reg, list):
            reg = reg[0] if reg else ""
        return _clean_registrar(str(reg or ""))

    try:
        import concurrent.futures as _cf
        ex = _cf.ThreadPoolExecutor(max_workers=1)
        fut = ex.submit(_py_whois)
        try:
            reg = fut.result(timeout=timeout)
            ex.shutdown(wait=False)
            if reg:
                return reg
        except _cf.TimeoutError:
            ex.shutdown(wait=False)
    except Exception:  # noqa: BLE001
        pass
    cli = shutil.which("whois")
    if cli:
        try:
            p = subprocess.run([cli, domain], capture_output=True,
                               text=True, errors="replace", timeout=timeout)
            for line in p.stdout.splitlines():
                low = line.lower()
                if "registrar:" in low and "url" not in low and "iana" not in low:
                    val = line.split(":", 1)[1].strip()
                    val = _clean_registrar(val)
                    if val:
                        return val
        except (OSError, subprocess.SubprocessError):
            pass
    return ""

def backfill_hits(hits: list[TwistHit], whois_delay: float = 2.0,
                  ns_delay: float = 0.2, verbose: bool = True) -> list[TwistHit]:
    """Re-verify NS and fill in registrar for every registered look-alike."""
    reg_todo = [h for h in hits if _needs_backfill([h.registrar])]

    if verbose and hits:
        print(f"[dnstwist] re-verifying NS for {len(hits)} look-alike(s) + "
              f"backfilling {len(reg_todo)} registrar(s) "
              f"({whois_delay}s apart, uncapped)")

    for h in hits:
        found = _backfill_ns(h.domain)
        if found:
            h.dns_ns = _sort_ns(found)
            h.ns_backfilled = True
        elif not h.dns_ns:
            h.ns_dead = True
        if ns_delay:
            time.sleep(ns_delay)

    for h in reg_todo:
        reg = _backfill_registrar(h.domain)
        if reg:
            h.registrar = reg
            h.registrar_backfilled = True
        else:
            h.registrar_dead = True
        if whois_delay:
            time.sleep(whois_delay)

    if verbose and reg_todo:
        print(f"[dnstwist] registrar backfill ran {len(reg_todo)} lookup(s)")
    return hits

def process_domain(domain: str, outdir: Path, command_log: Path,
                   whois: bool = False, backfill: bool = True,
                   whois_delay: float = 2.0,
                   dry_run: bool = False) -> str:
    json_out = run_dnstwist(domain, outdir, command_log, whois=whois, dry_run=dry_run)
    if dry_run or json_out is None:
        return ""
    hits = solve_hits(domain, json_out)
    if backfill:
        backfill_hits(hits, whois_delay=whois_delay)
    safe = domain.replace("/", "_")
    fix_csv(domain, hits, outdir / f"dnstwist_{safe}.csv")
    report = purify_report(domain, hits)
    (outdir / f"dnstwist_{safe}.txt").write_text(report)
    return report
