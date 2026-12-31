"""Subdomain enumeration (passive discovery and verification)."""
from __future__ import annotations

import shlex
import shutil
import subprocess
from pathlib import Path

def _prompt_resolvers(default: str = "") -> str:
    """Ask the operator for the resolvers file path; return it."""
    from .aspect import is_unattended
    if is_unattended():
        return default
    try:
        ans = input(f"Path to resolvers file{f' [{default}]' if default else ''}: ").strip()
    except EOFError:
        return default
    return ans or default

def _tools_present(tools=("subfinder", "shuffledns", "dnsx")) -> list[str]:
    """Return any of the given required tools missing from PATH."""
    missing = []
    for t in tools:
        if shutil.which(t) is None:
            missing.append(t)
    return missing

def run_subdomain_enum(domain: str, outdir: Path, command_log: Path,
                       resolvers: str = "", dry_run: bool = False,
                       dnsx_threads: int = 25, dnsx_retries: int = 5,
                       shuffledns_threads: int = 75) -> Path | None:
    """Run subfinder enumeration, then the shuffledns|dnsx resolve stage if resolvers exist."""
    if not resolvers:
        resolvers = _prompt_resolvers()
    resolve_ok = bool(resolvers) and (dry_run or Path(resolvers).is_file())
    if not resolve_ok:
        if not resolvers:
            print("[subdomains] no resolvers file, running subfinder enumeration "
                  "only (skipping shuffledns/dnsx resolve stage)")
        else:
            print(f"[subdomains] resolvers file not found: {resolvers}, running "
                  f"subfinder enumeration only (skipping resolve stage)")

    safe = domain.replace("/", "_")
    raw_out = outdir / f"subdomains_{safe}.raw.txt"
    subfinder_out = outdir / f"subdomains_{safe}.subfinder.txt"

    if dry_run:
        cmd_preview = (f"subfinder -d {domain} -all -recursive -silent > {subfinder_out}"
                       + (f" ; cat {subfinder_out} | shuffledns -d {domain} "
                          f"-r {resolvers} -mode resolve -t {shuffledns_threads} "
                          f"-silent | dnsx -a -cname -resp -json -t {dnsx_threads} "
                          f"-retry {dnsx_retries} -silent" if resolve_ok else ""))
        with open(command_log, "a") as log:
            log.write(cmd_preview + f"  > {raw_out}\n")
        print("[dry-run]", cmd_preview, ">", raw_out)
        return raw_out

    need = ("subfinder", "shuffledns", "dnsx") if resolve_ok else ("subfinder",)
    missing = _tools_present(need)
    if missing:
        print(f"[subdomains] missing tools on PATH: {', '.join(missing)}, skipping")
        return None

    sf_cmd = ["subfinder", "-d", domain, "-all", "-recursive", "-silent"]
    with open(command_log, "a") as log:
        log.write(" ".join(sf_cmd) + f"  > {subfinder_out}\n")
    try:
        with open(subfinder_out, "w") as sfo:
            proc = subprocess.run(sf_cmd, stdout=sfo, stderr=subprocess.PIPE,
                                  text=True, errors="replace", timeout=600)
        n_enum = sum(1 for _ in open(subfinder_out)) if subfinder_out.exists() else 0
        if proc.returncode != 0:
            print(f"[subdomains] WARNING: subfinder exited {proc.returncode}, "
                  f"enumeration may be incomplete. stderr: "
                  f"{(proc.stderr or '').strip()[:200]}")
        if n_enum == 0:
            print(f"[subdomains] NOTE: subfinder found 0 names for {domain}. "
                  f"If this domain should have subdomains, check subfinder's API "
                  f"keys/config (~/.config/subfinder/provider-config.yaml) and "
                  f"network, validation will run but there's nothing new to verify.")
        else:
            print(f"[subdomains] subfinder enumerated {n_enum} candidate name(s)")
    except subprocess.TimeoutExpired:
        print("[subdomains] subfinder timed out (600s), using whatever it wrote")
        n_enum = sum(1 for _ in open(subfinder_out)) if subfinder_out.exists() else 0
    except (OSError, subprocess.SubprocessError) as e:
        print(f"[subdomains] subfinder failed to run: {e}, skipping this domain")
        return None

    if not resolve_ok:
        print("[subdomains] enumeration-only (no resolve stage): "
              f"{subfinder_out.name} is the output for host validation")
        return subfinder_out if subfinder_out.exists() else None

    q_subfinder_out = shlex.quote(str(subfinder_out))
    q_domain = shlex.quote(domain)
    q_resolvers = shlex.quote(str(resolvers))
    pipeline = (
        f"cat {q_subfinder_out} "
        f"| shuffledns -d {q_domain} -r {q_resolvers} -mode resolve -t {shuffledns_threads} -silent "
        f"| dnsx -a -cname -resp -json -t {dnsx_threads} -retry {dnsx_retries} -silent"
    )
    with open(command_log, "a") as log:
        log.write(pipeline + f"  > {raw_out}\n")
    with open(raw_out, "w") as out:
        subprocess.run(pipeline, shell=True, stdout=out, check=False)
    return raw_out if raw_out.exists() else None

import csv
import re
from dataclasses import dataclass, field

@dataclass
class DnsxRecord:
    subdomain: str
    rtype: str
    value: str

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
_LINE_RE = re.compile(r"^(?P<host>\S+)\s+\[(?P<type>[A-Z]+)\]\s+\[(?P<value>[^\]]+)\]")

def solve_dnsx(raw_path: Path) -> list[DnsxRecord]:
    records: list[DnsxRecord] = []
    try:
        text = raw_path.read_text(errors="replace")
    except FileNotFoundError:
        return records

    import json as _json
    for line in text.splitlines():
        line = _ANSI_RE.sub("", line).strip()
        if not line:
            continue

        if line.startswith("{"):
            try:
                obj = _json.loads(line)
            except ValueError:
                continue
            host = (obj.get("host") or "").strip().lower().rstrip(".")
            if not host:
                continue
            for ip in obj.get("a", []) or []:
                records.append(DnsxRecord(host, "A", str(ip).strip().rstrip(".")))
            for cn in obj.get("cname", []) or []:
                records.append(DnsxRecord(host, "CNAME", str(cn).strip().rstrip(".")))
            if not obj.get("a") and not obj.get("cname"):
                records.append(DnsxRecord(host, "A", ""))
            continue

        m = _LINE_RE.match(line)
        if m:
            records.append(DnsxRecord(
                subdomain=m.group("host").strip().lower().rstrip("."),
                rtype=m.group("type").strip().upper(),
                value=m.group("value").strip().rstrip("."),
            ))
            continue

        if re.fullmatch(r"[a-z0-9._-]+\.[a-z]{2,}", line, re.IGNORECASE):
            records.append(DnsxRecord(line.lower().rstrip("."), "A", ""))
    return records

def correlate_to_targets(records: list[DnsxRecord],
                         target_ips: set[str]) -> tuple[dict[str, list[str]], list[dict]]:
    """Correlate resolved subdomains against the known target IPs."""
    by_sub: dict[str, dict[str, list[str]]] = {}
    for r in records:
        d = by_sub.setdefault(r.subdomain, {"A": [], "CNAME": []})
        if r.rtype == "A":
            d["A"].append(r.value)
        elif r.rtype == "CNAME":
            d["CNAME"].append(r.value)

    enrichment: dict[str, list[str]] = {}
    inventory: list[dict] = []
    for sub, recs in sorted(by_sub.items()):
        ips = recs["A"]
        cnames = recs["CNAME"]
        matched = [ip for ip in ips if ip in target_ips]
        for ip in matched:
            enrichment.setdefault(ip, [])
            if sub not in enrichment[ip]:
                enrichment[ip].append(sub)
        if ips:
            for ip in ips:
                inventory.append({
                    "subdomain": sub,
                    "ip": ip,
                    "cname": ", ".join(cnames),
                    "matched_target": "Y" if ip in target_ips else "",
                })
        else:
            inventory.append({
                "subdomain": sub, "ip": "",
                "cname": ", ".join(cnames), "matched_target": "",
            })
    return enrichment, inventory

def run_phase0_correlation(domains: list[str], target_ips: set[str],
                           outdir: Path, command_log: Path,
                           resolvers_file: str = "",
                           dry_run: bool = False) -> tuple[dict, list]:
    """Run enumeration for each domain and correlate to target IPs."""
    all_records: list[DnsxRecord] = []
    for domain in domains:
        raw = run_subdomain_enum(domain, outdir, command_log,
                                 resolvers=resolvers_file, dry_run=dry_run)
        if raw:
            all_records.extend(solve_dnsx(raw))
    enrichment, inventory = correlate_to_targets(all_records, target_ips)
    if not dry_run:
        import csv
        inv_csv = outdir / "subdomain_inventory.csv"
        with open(inv_csv, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["Subdomain", "Resolved IP", "CNAME", "Matched Target"])
            for row in inventory:
                w.writerow([row["subdomain"], row["ip"], row["cname"],
                            row["matched_target"]])
        n_match = sum(1 for r in inventory if r["matched_target"] == "Y")
        print(f"[subdomains] {len(inventory)} subdomain record(s), "
              f"{n_match} matched to target IP(s) -> {inv_csv}")
    return enrichment, inventory

def _pick_value(records: list[DnsxRecord]) -> tuple[str, str]:
    """Choose the representative (type, value) for one subdomain's records."""
    cnames = [r.value for r in records if r.rtype == "CNAME" and r.value]
    if cnames:
        shortest = min(cnames, key=len)
        return ("CNAME", shortest)
    a_records = [r.value for r in records if r.rtype == "A" and r.value]
    if a_records:
        return ("A", a_records[0])
    if records:
        return (records[0].rtype, records[0].value)
    return ("", "")

def fix_raw_csv(records: list[DnsxRecord], csv_path: Path) -> int:
    """Write every record to a raw CSV; return the number of rows."""
    with open(csv_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["subdomain", "type", "value"])
        for r in records:
            w.writerow([r.subdomain, r.rtype, r.value])
    return len(records)

def fix_cleaned_csv(records: list[DnsxRecord], csv_path: Path) -> int:
    """Write one row per unique subdomain to a cleaned CSV; return the row count."""
    by_sub: dict[str, list[DnsxRecord]] = {}
    for r in records:
        by_sub.setdefault(r.subdomain, []).append(r)

    rows = []
    for sub in sorted(by_sub):
        rtype, value = _pick_value(by_sub[sub])
        rows.append([sub, rtype, value])

    with open(csv_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["subdomain", "type", "value"])
        w.writerows(rows)
    return len(rows)

def process_domain(domain: str, outdir: Path, command_log: Path,
                   resolvers: str = "", dry_run: bool = False) -> Path | None:
    """Run enumeration and write raw and cleaned CSVs; return the output path."""
    out = run_subdomain_enum(domain, outdir, command_log,
                             resolvers=resolvers, dry_run=dry_run)
    if dry_run or out is None:
        return None
    safe = domain.replace("/", "_")
    subfinder_out = outdir / f"subdomains_{safe}.subfinder.txt"
    if Path(out) == subfinder_out:
        n = sum(1 for _ in open(out)) if Path(out).is_file() else 0
        print(f"[subdomains] {domain}: {n} enumerated name(s) "
              f"(no resolve stage; {subfinder_out.name} ready for host validation)")
        return out
    records = solve_dnsx(out)
    raw_csv = outdir / f"subdomains_{safe}.raw.csv"
    clean_csv = outdir / f"subdomains_{safe}.clean.csv"
    fix_raw_csv(records, raw_csv)
    n = fix_cleaned_csv(records, clean_csv)
    print(f"[subdomains] {domain}: {len(records)} records -> {n} unique subdomains")
    return clean_csv
