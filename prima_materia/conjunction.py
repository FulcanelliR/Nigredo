"""Nessus/nmap reconciliation, honeypot detection, and the evidence-driven web-URL pool."""
from __future__ import annotations

import re
from pathlib import Path

HONEYPOT_QMARK_THRESHOLD = 7

_WEB_PORTS = {80: "http", 443: "https", 8080: "http", 8443: "https",
              8000: "http", 8888: "http", 8008: "http", 4443: "https"}
_WEB_SVC_RE = re.compile(r"\b(https?|www|http-proxy|http-alt|ssl/http)\b", re.I)

def qmark_ports(host: dict) -> list:
    """Return the (proto, port) list on a Nessus host with uncertain service detection."""
    out = []
    for key, pd in (host.get("ports") or {}).items():
        svc = (pd.get("service") or "")
        if svc.strip().endswith("?"):
            out.append(key)
    return out

def uncertain_remote_ports(host: dict) -> list:
    """'?' ports seen only by remote (non-credentialed) detection."""
    out = []
    for key, pd in (host.get("ports") or {}).items():
        svc = (pd.get("service") or "")
        if not svc.strip().endswith("?"):
            continue
        if not pd.get("credentialed", False):
            out.append(key)
    return out

def is_honeypot(host: dict, threshold: int = HONEYPOT_QMARK_THRESHOLD) -> bool:
    """True if the host has more than threshold uncertain remote-only ports."""
    q = qmark_ports(host)
    if not q:
        return False
    have_provenance = any("credentialed" in (pd or {})
                          for pd in (host.get("ports") or {}).values())
    if have_provenance:
        return len(uncertain_remote_ports(host)) > threshold
    return len(q) > threshold

def honeypot_report(nessus_hosts: dict,
                    threshold: int = HONEYPOT_QMARK_THRESHOLD) -> dict:
    """Return {ip: qmark_count} for every host flagged as a likely honeypot."""
    flagged = {}
    for ip, host in (nessus_hosts or {}).items():
        if is_honeypot(host, threshold):
            flagged[ip] = len(uncertain_remote_ports(host)) or len(qmark_ports(host))
    return flagged

def nessus_open_ports(host: dict) -> dict:
    """Return {port -> {'service', 'uncertain'}} for a Nessus host's TCP ports."""
    out = {}
    for (proto, port), pd in (host.get("ports") or {}).items():
        if proto != "tcp":
            continue
        svc = (pd.get("service") or "").strip()
        out[port] = {"service": svc.rstrip("?").strip() or "unknown",
                     "uncertain": svc.endswith("?")}
    return out

def ports_nmap_missed(nessus_ports: dict, nmap_confirmed: set) -> list:
    """Sorted list of ports Nessus reported open that nmap did not confirm."""
    return sorted(p for p in nessus_ports if p not in (nmap_confirmed or set()))

def coagula_directed_scan_cmd(ip: str, ports: list, outdir: Path,
                            version_intensity: int = 7) -> list:
    """nmap command to confirm a specific set of known-open ports."""
    plist = ",".join(str(p) for p in ports)
    safe = ip.replace(":", "_").replace("/", "_")
    return [
        "nmap", "-sT", "-Pn", "-sV",
        f"--version-intensity", str(version_intensity),
        "--max-retries", "5", "-T3",
        "--host-timeout", "10m",
        "-p", plist,
        "-oX", str(Path(outdir) / f"reconcile_{safe}.xml"),
        ip,
    ]

def _is_web(port: int, service: str = "") -> bool:
    """True if the port is a known web port or its service is web-like."""
    if port in _WEB_PORTS:
        return True
    if service and _WEB_SVC_RE.search(service):
        return True
    return False

def _scheme_for(port: int, service: str = "") -> str:
    """Pick http vs https for a web port."""
    if port in (443, 8443, 4443):
        return "https"
    if service and re.search(r"https|ssl", service, re.I):
        return "https"
    return _WEB_PORTS.get(port, "http")

def _url(scheme: str, host: str, port: int) -> str:
    """Build a URL, dropping the default port for the scheme."""
    default = (scheme == "https" and port == 443) or (scheme == "http" and port == 80)
    return f"{scheme}://{host}" if default else f"{scheme}://{host}:{port}"

def coagula_web_pool(sources: dict) -> list:
    """Union web URLs from every evidence source; returns a deduped, sorted list."""
    seen = set()
    urls = []
    for src, entries in (sources or {}).items():
        for entry in entries or []:
            if isinstance(entry, str) and "://" in entry:
                u = entry.strip()
                if u and u not in seen:
                    seen.add(u)
                    urls.append(u)
                continue
            try:
                host, port, service = entry
            except (ValueError, TypeError):
                continue
            if not host:
                continue
            port = int(port) if port else 0
            if port and _is_web(port, service):
                u = _url(_scheme_for(port, service), host, port)
                if u not in seen:
                    seen.add(u)
                    urls.append(u)
    return sorted(urls)

def web_entries_from_nessus(nessus_hosts: dict, honeypot_ips: set = None) -> list:
    """Extract (host, port, service) web entries from Nessus, skipping honeypots."""
    honeypot_ips = honeypot_ips or set()
    out = []
    for ip, host in (nessus_hosts or {}).items():
        if ip in honeypot_ips:
            continue
        names = host.get("hostnames") or []
        target = names[0] if names else ip
        for (proto, port), pd in (host.get("ports") or {}).items():
            if proto != "tcp":
                continue
            svc = (pd.get("service") or "").rstrip("?").strip()
            if _is_web(port, svc):
                out.append((target, port, svc))
    return out
