"""Shodan passive IP enrichment via InternetDB and optional host lookup."""
from __future__ import annotations

import csv
import json
import time
from dataclasses import dataclass, field
from pathlib import Path

try:
    import requests
except ImportError:  # pragma: no cover
    requests = None

INTERNETDB_URL = "https://internetdb.shodan.io/{ip}"
SHODAN_HOST_URL = "https://api.shodan.io/shodan/host/{ip}"

def _looks_like_ip(s: str) -> bool:
    parts = s.strip().split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(p) <= 255 for p in parts)
    except ValueError:
        return False

@dataclass
class ShodanHost:
    ip: str = ""
    ports: list = field(default_factory=list)
    vulns: list = field(default_factory=list)
    cpes: list = field(default_factory=list)
    hostnames: list = field(default_factory=list)
    tags: list = field(default_factory=list)
    org: str = ""
    os: str = ""
    products: list = field(default_factory=list)
    source: str = "internetdb"

    def as_row(self) -> list:
        return [self.ip,
                ", ".join(str(p) for p in sorted(self.ports)),
                ", ".join(self.vulns),
                ", ".join(self.cpes),
                ", ".join(self.hostnames),
                ", ".join(self.tags),
                self.org, self.os,
                ", ".join(self.products),
                self.source]

def _cache_path(outdir: Path) -> Path:
    return Path(outdir) / ".shodan_cache.json"

def _load_cache(outdir: Path) -> dict:
    p = _cache_path(outdir)
    if p.is_file():
        try:
            return json.loads(p.read_text())
        except (ValueError, OSError):
            return {}
    return {}

def _save_cache(outdir: Path, cache: dict) -> None:
    try:
        _cache_path(outdir).write_text(json.dumps(cache))
    except OSError:
        pass

def lookup_internetdb(ip: str, timeout: int = 15) -> ShodanHost | None:
    """InternetDB lookup; returns ShodanHost or None."""
    if requests is None:
        return None
    try:
        r = requests.get(INTERNETDB_URL.format(ip=ip), timeout=timeout)
    except requests.RequestException:
        return None
    if r.status_code == 404:
        return ShodanHost(ip=ip, source="internetdb")
    if r.status_code != 200:
        return None
    try:
        d = r.json()
    except ValueError:
        return None
    return ShodanHost(
        ip=ip,
        ports=d.get("ports", []) or [],
        vulns=d.get("vulns", []) or [],
        cpes=d.get("cpes", []) or [],
        hostnames=d.get("hostnames", []) or [],
        tags=d.get("tags", []) or [],
        source="internetdb",
    )

def submit_ondemand_scan(ips, api_key: str, outdir: Path,
                         command_log: Path, timeout: int = 30) -> dict:
    """Submit a Shodan on-demand scan for the given IPs; return a record dict."""
    if requests is None or not api_key:
        return {}
    ip_list = [ip for ip in (ips or []) if _looks_like_ip(ip)]
    if not ip_list:
        return {}
    try:
        r = requests.post(
            "https://api.shodan.io/shodan/scan",
            params={"key": api_key},
            data={"ips": ",".join(ip_list)},
            timeout=timeout,
        )
    except requests.RequestException as e:
        msg = str(e).replace(api_key, "***") if api_key else str(e)
        _log_scan(command_log, f"submit failed (network): {msg}")
        return {}
    if r.status_code == 403:
        _log_scan(command_log, "submit rejected 403 (auth/out of scan credits) "
                               ",  skipping on-demand scan gracefully")
        print("[shodan] on-demand scan skipped: 403 (check key / scan credits)")
        return {}
    if r.status_code != 200:
        _log_scan(command_log, f"submit non-200: {r.status_code}")
        return {}
    try:
        d = r.json()
    except ValueError:
        return {}
    scan_id = d.get("id", "")
    if not scan_id:
        return {}
    import json as _json
    import time as _time
    record = {"scan_id": scan_id, "ips": ip_list,
              "count": d.get("count", len(ip_list)),
              "credits_left": d.get("credits_left"),
              "submitted_at": _time.time()}
    try:
        (Path(outdir) / "shodan_scan_pending.json").write_text(_json.dumps(record))
    except OSError:
        pass
    print(f"[shodan] on-demand scan submitted: {record['count']} IP(s), "
          f"scan id {scan_id} (results collected at end of run)")
    _log_scan(command_log, f"submitted scan {scan_id} for {len(ip_list)} IP(s)")
    return record

def collect_ondemand_scan(outdir: Path, api_key: str, client: str = "",
                          command_log: Path = None, timeout: int = 30,
                          ledger=None) -> int:
    """Collect a previously-submitted on-demand scan's results; return count saved."""
    import json as _json
    pending_f = Path(outdir) / "shodan_scan_pending.json"
    if not pending_f.is_file() or requests is None or not api_key:
        return 0
    try:
        rec = _json.loads(pending_f.read_text())
    except (OSError, ValueError):
        return 0
    ips = rec.get("ips", []) or []
    if not ips:
        return 0
    safe_client = _safe_name(client) if client else "client"
    saved = 0
    for ip in ips:
        try:
            r = requests.get(SHODAN_HOST_URL.format(ip=ip),
                             params={"key": api_key}, timeout=timeout)
            if r.status_code != 200:
                continue
            data = r.json()
        except (requests.RequestException, ValueError):
            continue
        fname = f"{safe_client}-{ip}-shodan.json"
        try:
            (Path(outdir) / fname).write_text(_json.dumps(data, indent=2))
            saved += 1
        except OSError:
            continue
    if saved and command_log:
        _log_scan(command_log, f"collected {saved} on-demand scan result(s)")
    if saved:
        print(f"[final:shodan-scan] collected {saved} on-demand scan result(s) "
              f"-> {safe_client}-<ip>-shodan.json")
    if ledger is not None and saved:
        try:
            ledger.record("shodan", saved, kind="estimated",
                          note=f"on-demand scan collection ({saved} host lookups)")
        except Exception as e:  # noqa: BLE001
            print(f"[shodan] credit not recorded: {e}")
    return saved

def _safe_name(s: str) -> str:
    """Filesystem-safe token for filenames."""
    import re as _re
    return _re.sub(r"[^A-Za-z0-9._-]", "_", str(s)).strip("_") or "client"

def _log_scan(command_log, msg: str) -> None:
    if not command_log:
        return
    try:
        with open(command_log, "a") as f:
            f.write(f"[shodan-scan] {msg}\n")
    except OSError:
        pass

class ShodanOutOfCredits(Exception):
    """Raised when a host lookup hits 401/403/429."""

def lookup_host(ip: str, api_key: str, timeout: int = 30) -> ShodanHost | None:
    """Full Shodan host lookup; returns ShodanHost or None."""
    if requests is None or not api_key:
        return None
    try:
        r = requests.get(SHODAN_HOST_URL.format(ip=ip),
                         params={"key": api_key}, timeout=timeout)
    except requests.RequestException:
        return None
    if r.status_code in (401, 403, 429):
        raise ShodanOutOfCredits(f"host lookup returned {r.status_code}")
    if r.status_code != 200:
        return None
    try:
        d = r.json()
    except ValueError:
        return None
    products = []
    for banner in d.get("data", []) or []:
        prod = banner.get("product", "")
        ver = banner.get("version", "")
        if prod:
            products.append(f"{prod} {ver}".strip())
    return ShodanHost(
        ip=ip,
        ports=d.get("ports", []) or [],
        vulns=list((d.get("vulns", {}) or {}).keys()) if isinstance(d.get("vulns"), dict)
              else (d.get("vulns", []) or []),
        cpes=d.get("cpes", []) or [],
        hostnames=d.get("hostnames", []) or [],
        tags=d.get("tags", []) or [],
        org=d.get("org", "") or "",
        os=d.get("os", "") or "",
        products=products,
        source="host",
    )

def enrich(target_ips, outdir: Path, command_log: Path,
           use_host_lookup: bool = False, api_key: str = "",
           host_lookup_cap: int = 50, rate_delay: float = 1.0,
           ledger=None, dry_run: bool = False) -> list[ShodanHost]:
    """Enrich the target IPs with Shodan passive data."""
    outdir = Path(outdir)
    ips = sorted({ip.strip() for ip in target_ips if _looks_like_ip(ip.strip())})
    if not ips:
        print("[shodan] no target IPs to enrich, skipping")
        return []

    with open(command_log, "a") as log:
        log.write(f"shodan enrich {len(ips)} IP(s) "
                  f"(internetdb{' + host-lookup' if use_host_lookup else ''})\n")
    if dry_run:
        print(f"[dry-run] shodan enrich {len(ips)} IP(s)")
        return []

    cache = _load_cache(outdir)
    results: list[ShodanHost] = []
    host_lookups_done = 0

    print(f"[shodan] enriching {len(ips)} target IP(s) via InternetDB (free)"
          + (f" + host lookup (cap {host_lookup_cap})" if use_host_lookup else ""))

    for ip in ips:
        ckey_idb = f"idb:{ip}"
        host = None
        if ckey_idb in cache:
            host = ShodanHost(**cache[ckey_idb])
        else:
            host = lookup_internetdb(ip)
            if host:
                cache[ckey_idb] = host.__dict__
                time.sleep(rate_delay)

        if use_host_lookup and api_key and host_lookups_done < host_lookup_cap:
            ckey_h = f"host:{ip}"
            if ckey_h in cache:
                rich = ShodanHost(**cache[ckey_h])
                host = rich or host
            elif ledger is not None and not ledger.gate("shodan", 1):
                print("[shodan] shodan budget reached (held by policy); stopping "
                      "host lookups, continuing with InternetDB only")
                use_host_lookup = False
            else:
                try:
                    rich = lookup_host(ip, api_key)
                except ShodanOutOfCredits as e:
                    print(f"[shodan] {e}, stopping host lookups, "
                          f"continuing with InternetDB only")
                    use_host_lookup = False
                    rich = None
                if rich:
                    cache[ckey_h] = rich.__dict__
                    host = rich
                    host_lookups_done += 1
                    if ledger is not None:
                        try:
                            ledger.record("shodan", 1, kind="estimated",
                                          note=f"host lookup {ip}")
                        except Exception as e:  # noqa: BLE001
                            print(f"[shodan] {e}; stopping host lookups")
                            use_host_lookup = False
                    time.sleep(rate_delay)

        if host and (host.ports or host.vulns or host.hostnames):
            results.append(host)

    _save_cache(outdir, cache)

    safe_n = len(results)
    n_vulns = sum(len(h.vulns) for h in results)
    raw = outdir / "shodan_enrichment.json"
    raw.write_text(json.dumps([h.__dict__ for h in results], indent=2))
    csv_path = outdir / "shodan_enrichment.csv"
    with open(csv_path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["IP", "Ports", "Vulns (CVE)", "CPEs", "Hostnames", "Tags",
                    "Org", "OS", "Products", "Source"])
        for h in results:
            w.writerow(h.as_row())
    print(f"[\u2713] shodan: enriched {safe_n} IP(s), {n_vulns} CVE(s) flagged "
          f"-> {csv_path.name}")
    if host_lookups_done:
        print(f"    (host lookups used: {host_lookups_done}/{host_lookup_cap} budget; "
              f"recorded per lookup)")
    return results
