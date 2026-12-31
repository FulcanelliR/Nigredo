"""Burp Suite export: project-scope JSON and a consolidated discovered-URL list."""
from __future__ import annotations
import json
import re
from pathlib import Path
from urllib.parse import urlsplit

_URL_RE = re.compile(r'https?://[^\s"\'<>]+')

_URL_SOURCES = [
    "*_live_urls.txt", "web_urls*.txt", "discovered_urls*.txt",
    "katana_output.txt", "gau_output.txt", "ffuf_hits.txt", "ffuf_*.json",
    "feroxbuster_*.txt", "feroxbuster_*.json", "tls_endpoints.txt",
    "*/raw.csv",
    "*/report.csv",
    "*/js/*.txt",
]

_CHUNK = 1 << 20       # 1 MiB read window
_OVERLAP = 2048

def collect_urls(outdir) -> list[str]:
    """Collect every discovered URL across the source files."""
    outdir = Path(outdir)
    seen, out = set(), []
    for patt in _URL_SOURCES:
        for p in outdir.glob(patt):
            try:
                fh = p.open("r", errors="replace")
            except OSError:
                continue
            with fh:
                tail = ""
                while True:
                    try:
                        chunk = fh.read(_CHUNK)
                    except OSError:
                        break
                    if not chunk:
                        break
                    buf = tail + chunk
                    for m in _URL_RE.findall(buf):
                        m = m.rstrip('.,;")\'')
                        if m not in seen:
                            seen.add(m)
                            out.append(m)
                    tail = buf[-_OVERLAP:]
    return sorted(out)

def coagula_scope_json(outdir, primary_domains: list[str]) -> Path:
    """Write burp_scope.json with advanced scope include rules."""
    outdir = Path(outdir)
    hosts = set()
    for d in (primary_domains or []):
        d = (d or "").strip()
        if d:
            hosts.add(d)
            hosts.add(rf".*\.{re.escape(d)}")
    urls = collect_urls(outdir)
    for u in urls:
        try:
            host = urlsplit(u).hostname or ""
        except ValueError:
            continue
        if host and any(host == d or host.endswith("." + d)
                        for d in (primary_domains or [])):
            hosts.add(re.escape(host))
    scope = {
        "target": {
            "scope": {
                "advanced_mode": True,
                "include": [{"enabled": True, "protocol": "any",
                             "host": h, "file": "^/.*"} for h in sorted(hosts)],
                "exclude": [],
            }
        }
    }
    out = outdir / "burp_scope.json"
    out.write_text(json.dumps(scope, indent=2))
    return out

def coagula_url_feed(outdir) -> tuple[Path, list[str]]:
    """Write burp_urls.txt from nuclei's target list, or discovered URLs."""
    outdir = Path(outdir)
    nt = outdir / "nuclei_targets.txt"
    if nt.is_file() and nt.stat().st_size > 0:
        urls = [u.strip() for u in nt.read_text(errors="replace").splitlines() if u.strip()]
    else:
        urls = collect_urls(outdir)
    urls = list(dict.fromkeys(urls))
    out = outdir / "burp_urls.txt"
    out.write_text("\n".join(urls) + ("\n" if urls else ""))
    return out, urls
