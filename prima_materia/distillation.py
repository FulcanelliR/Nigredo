"""Phase-0 scan summary sheet: one row per IP:port with nuclei/testssl tallies."""
from __future__ import annotations

import json
import glob
import ipaddress
import re
from pathlib import Path
from urllib.parse import urlparse
from .sonde import coagula_web_url

from openpyxl.styles import Font, PatternFill, Alignment

FONT = "Roboto"
FONT_SIZE = 11
HEADER_FILL = PatternFill("solid", start_color="1F2937")
HEADER_FONT = Font(name=FONT, size=FONT_SIZE, bold=True, color="FFFFFF")
BODY_FONT = Font(name=FONT, size=FONT_SIZE)

NUCLEI_SEVERITIES = ["critical", "high", "medium", "low"]

TESTSSL_VULNS = [
    ("cert_expirationStatus", "Expired Cert"),
    ("cert_selfSigned", "Self-Signed"),
    ("cert_chain_of_trust", "Chain Trust"),
    ("SWEET32", "SWEET32"),
    ("RC4", "BAR MITZVAH (RC4)"),
    ("LOGJAM", "Logjam"),
    ("FREAK", "FREAK"),
    ("POODLE_SSL", "POODLE"),
    ("BEAST", "BEAST"),
    ("DROWN", "DROWN"),
    ("ROBOT", "ROBOT"),
    ("heartbleed", "Heartbleed"),
    ("CCS", "CCS"),
    ("SSLv2", "SSLv2"),
    ("SSLv3", "SSLv3"),
    ("TLS1", "TLS1.0"),
    ("TLS1_1", "TLS1.1"),
]

import re as _re_scrub
# Control chars openpyxl rejects at cell-assignment time.
_ILLEGAL_RE = _re_scrub.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")

def _scrub(v):
    """Make a string safe for an .xlsx cell; non-strings pass through."""
    if not isinstance(v, str):
        return v
    s = _ILLEGAL_RE.sub("", v)
    if s and (s[0] in "=@" or (s[0] in "+-" and not s[1:2].isdigit())):
        s = "'" + s
    return s

def _banner(svc: dict) -> str:
    bits = [svc.get("product", ""), svc.get("version", ""), svc.get("extrainfo", "")]
    return " ".join(b for b in bits if b).strip()

def _is_iis(svc: dict) -> str:
    """Y if nmap's data indicates IIS."""
    product = (svc.get("product", "") or "").lower()
    cpes = " ".join(svc.get("cpe", []) or []).lower()
    if "iis" in product or "microsoft-iis" in product or ":iis:" in cpes \
            or "microsoft:iis" in cpes:
        return "Y"
    return ""

def imbibe_hosts(outdir: Path) -> list[dict]:
    """Flatten results.json into per-IP:port rows with HVT fields."""
    rj = outdir / "results.json"
    if not rj.exists():
        return []
    data = json.loads(rj.read_text())
    rows = []
    for addr, info in data.items():
        host_os = ""
        if info.get("os_matches"):
            host_os = info["os_matches"][0]
        hostnames = ", ".join(info.get("hostnames", []) or [])
        for svc in info.get("services", []):
            cpe = ", ".join(svc.get("cpe", []) or [])
            os_field = svc.get("ostype", "") or host_os
            rows.append({
                "ip": addr,
                "port": int(svc.get("port", 0)),
                "service": svc.get("service", ""),
                "banner": _banner(svc),
                "resolved_url": svc.get("resolved_url", ""),
                "os": os_field,
                "cpe": cpe,
                "tunnel": svc.get("tunnel", ""),
                "hostname": svc.get("hostname", ""),
                "hostnames": hostnames,
                "iis": _is_iis(svc),
            })
    rows.sort(key=lambda r: (r["ip"], r["port"]))
    return rows

def nuclei_tally(outdir: Path) -> dict[tuple[str, int], dict[str, int]]:
    """Map (host, port) -> {severity: count} from nuclei.jsonl."""
    tally: dict[tuple[str, int], dict[str, int]] = {}
    jpath = outdir / "nuclei.jsonl"
    if not jpath.exists():
        return tally
    for line in jpath.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        sev = (obj.get("info", {}) or {}).get("severity", "").lower()
        if sev not in NUCLEI_SEVERITIES:
            continue
        matched = obj.get("matched-at") or obj.get("host") or obj.get("matched_at") or ""
        host, port = _host_port_from_target(matched)
        if not host:
            continue
        key = (host, port)
        tally.setdefault(key, {s: 0 for s in NUCLEI_SEVERITIES})
        tally[key][sev] += 1
    return tally

def _host_port_from_target(target: str) -> tuple[str, int]:
    """Extract (host, port) from a nuclei matched-at value (URL or host:port)."""
    if not target:
        return ("", 0)
    t = target.strip()
    if "://" in t:
        p = urlparse(t)
        host = p.hostname or ""
        port = p.port or (443 if p.scheme == "https" else 80)
        return (host, int(port))
    m = re.match(r"^([^:/\s]+):(\d+)", t)
    if m:
        return (m.group(1), int(m.group(2)))
    return (t, 0)

def testssl_tally(outdir: Path) -> dict[tuple[str, int], dict[str, int]]:
    """Map (host, port) -> {vuln_label: count} from testssl_*.json files."""
    tally: dict[tuple[str, int], dict[str, int]] = {}
    id_to_label = dict(TESTSSL_VULNS)
    for _endpoint, host, port_s, findings in iter_testssl_endpoints(outdir):
        try:
            port = int(port_s)
        except (ValueError, TypeError):
            port = 0
        for entry in findings:
            fid = entry.get("id", "")
            sev = (entry.get("severity", "") or "").upper()
            label = _match_vuln_label(fid, id_to_label)
            if not label:
                continue
            finding_txt = (entry.get("finding", "") or "")
            if label in ("Expired Cert", "Self-Signed", "Chain Trust"):
                if not _cert_is_problem(label, finding_txt):
                    continue
            else:
                if not _vuln_is_problem(sev, finding_txt):
                    continue
            key = (host, port)
            tally.setdefault(key, {})
            tally[key][label] = tally[key].get(label, 0) + 1
    return tally

def _vuln_is_problem(severity: str, finding: str) -> bool:
    f = (finding or "").lower()
    if "not vulnerable" in f or "not offered" in f or "not present" in f:
        return False
    if "vulnerable" in f or "offered" in f:
        return True
    return severity in ("HIGH", "MEDIUM", "CRITICAL")

def _iter_findings(obj):
    """Yield finding dicts from testssl JSON, tolerating nesting."""
    if isinstance(obj, list):
        for item in obj:
            yield from _iter_findings(item)
    elif isinstance(obj, dict):
        if "id" in obj and ("severity" in obj or "finding" in obj):
            yield obj
        else:
            for v in obj.values():
                if isinstance(v, (list, dict)):
                    yield from _iter_findings(v)

def solve_testssl_csv(path) -> list[dict]:
    """Parse a testssl.sh --csvfile into finding dicts."""
    import csv as _csv
    out: list[dict] = []
    try:
        with open(path, newline="", errors="replace") as fh:
            for row in _csv.reader(fh):
                if not row or len(row) < 5:
                    continue
                if row[0].strip().lower() == "id" and "fqdn" in row[1].lower():
                    continue
                out.append({
                    "id": row[0].strip(),
                    "ip": row[1].strip(),
                    "port": row[2].strip(),
                    "severity": row[3].strip(),
                    "finding": row[4].strip(),
                    "cve": row[5].strip() if len(row) > 5 else "",
                    "cwe": row[6].strip() if len(row) > 6 else "",
                })
    except OSError:
        return out
    return out

def _testssl_output_files(outdir) -> dict:
    """All testssl output files keyed by endpoint stem, csv preferred over json."""
    outdir = Path(outdir)
    by_stem: dict[str, Path] = {}

    def _consider(p: Path):
        stem = p.stem[len("testssl_"):] if p.stem.startswith("testssl_") else p.stem
        cur = by_stem.get(stem)
        if cur is None or (p.suffix.lower() == ".csv" and cur.suffix.lower() != ".csv"):
            by_stem[stem] = p

    for pat in ("testssl_*.csv", "testssl_*.json"):
        for p in list(outdir.glob(pat)) + list(outdir.rglob(pat)):
            _consider(p)
    return by_stem

def iter_testssl_endpoints(outdir):
    """Yield (endpoint, host, port, findings) per testssl endpoint."""
    for stem, p in _testssl_output_files(outdir).items():
        host, _, port_s = stem.rpartition("_")
        if not host:
            host, port_s = stem, ""
        endpoint = f"{host}:{port_s}" if port_s else stem
        if p.suffix.lower() == ".csv":
            findings = solve_testssl_csv(p)
        else:
            try:
                data = json.loads(Path(p).read_text(errors="replace"))
            except (ValueError, OSError):
                continue
            base = data if isinstance(data, list) else \
                (data.get("scanResult") or data.get("findings") or data)
            if isinstance(base, dict):
                base = [base]
            findings = list(_iter_findings(base))
        yield endpoint, host, port_s, findings

_EXACT_ONLY_VULN_IDS = {"SSLv2", "SSLv3", "TLS1", "TLS1_1"}

def _match_vuln_label(fid: str, id_to_label: dict) -> str:
    if not fid:
        return ""
    if fid in id_to_label:
        return id_to_label[fid]
    for vid, label in id_to_label.items():
        if vid in _EXACT_ONLY_VULN_IDS:
            continue
        if fid.startswith(vid) or vid.lower() in fid.lower():
            return label
    return ""

def _cert_is_problem(label: str, finding: str) -> bool:
    f = (finding or "").lower()
    if label == "Expired Cert":
        return "expired" in f
    if label == "Self-Signed":
        return "self-signed" in f or "self signed" in f
    if label == "Chain Trust":
        return ("not ok" in f or "fail" in f or "untrusted" in f
                or "chain of trust" in f and "ok" not in f)
    return False

# Suffixes that mark a cert name as an internal / private-cloud endpoint.
_INTERNAL_NAME_SUFFIXES = (
    ".local", ".internal", ".corp", ".lan", ".intranet", ".home", ".localdomain",
    ".svc.cluster.local", ".ec2.internal", ".compute.internal",
    ".internal.cloudapp.net",
)
# testssl ids whose finding text carries the cert's own names.
_CERT_NAME_IDS = ("cert_subjectAltName", "cert_commonName", "cert_CN", "cert_SAN")

# Common two-label public suffixes.
_MULTI_SUFFIXES = frozenset({
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "ltd.uk", "plc.uk", "net.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "id.au",
    "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz",
    "co.za", "org.za", "net.za", "gov.za", "ac.za",
    "co.jp", "or.jp", "ne.jp", "go.jp", "ac.jp",
    "com.br", "net.br", "org.br", "gov.br",
    "co.in", "net.in", "org.in", "gov.in", "ac.in",
    "com.cn", "net.cn", "org.cn", "gov.cn",
    "com.mx", "com.sg", "com.hk", "com.tr", "com.tw",
    "co.kr", "or.kr",
})

def _registrable(host: str) -> str:
    """Registrable domain (eTLD+1)."""
    h = (host or "").strip().rstrip(".").lower()
    parts = [p for p in h.split(".") if p]
    if len(parts) >= 3 and ".".join(parts[-2:]) in _MULTI_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else h

def _name_disclosure(name: str, scanned_host: str) -> str:
    """Reason string if a cert name leaks internal/unexpected info, else ''."""
    n = (name or "").strip().lower().lstrip("*.")
    if not n or n in ("", "--"):
        return ""
    try:
        ip = ipaddress.ip_address(n)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            return f"private/reserved IP in cert ({name})"
        return ""
    except ValueError:
        pass
    if any(n == s.lstrip(".") or n.endswith(s) for s in _INTERNAL_NAME_SUFFIXES):
        return f"internal/private-cloud hostname in cert ({name})"
    if scanned_host and _registrable(n) != _registrable(scanned_host):
        return f"different domain in cert ({name})"
    return ""

def split_testssl_findings(scanned_host: str, leaf: list[dict]):
    """Partition one endpoint's testssl findings into (env_rows, issue_rows)."""
    id_to_label = dict(TESTSSL_VULNS)
    env, issues = [], []
    for e in leaf:
        fid = e.get("id", "") or ""
        sev = (e.get("severity", "") or "").upper()
        finding = e.get("finding", "") or ""
        note = ""
        is_issue = False
        label = _match_vuln_label(fid, id_to_label)
        if label:
            prob = (_cert_is_problem(label, finding)
                    if label in ("Expired Cert", "Self-Signed", "Chain Trust")
                    else _vuln_is_problem(sev, finding))
            if prob:
                is_issue, note = True, label
        if not is_issue and sev in ("CRITICAL", "HIGH", "MEDIUM"):
            is_issue = True
        if fid.startswith(_CERT_NAME_IDS):
            reasons = {_name_disclosure(t, scanned_host)
                       for t in re.split(r"[\s,]+", finding)}
            reasons.discard("")
            if reasons:
                is_issue = True
                note = (note + "; " if note else "") + "; ".join(sorted(reasons))
        row = dict(e)
        row["note"] = note
        (issues if is_issue else env).append(row)
    return env, issues

def sns_flags(outdir: Path) -> dict[tuple[str, int], bool]:
    """Map (host, port) -> True if SNS reported the endpoint vulnerable."""
    flags: dict[tuple[str, int], bool] = {}
    for sf in glob.glob(str(outdir / "sns_*.txt")):
        name = Path(sf).stem[len("sns_"):]
        if "_" not in name:
            continue
        host, _, port_s = name.rpartition("_")
        try:
            port = int(port_s)
        except ValueError:
            continue
        try:
            text = Path(sf).read_text(errors="replace")
        except FileNotFoundError:
            continue
        vulnerable = "VULNERABLE" in text.upper() and "NOT VULNERABLE" not in text.upper()
        flags[(host, port)] = vulnerable
    return flags

def feroxbuster_findings(outdir: Path) -> list[dict]:
    """Parse feroxbuster JSON-lines output into findings rows."""
    findings: list[dict] = []
    seen: set[tuple] = set()
    INFORMATIVE = {200, 201, 204, 301, 302, 307, 308, 401, 403, 405, 500}
    for jf in sorted(glob.glob(str(outdir / "feroxbuster_*.json"))):
        for line in Path(jf).read_text(errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if obj.get("type") != "response":
                continue
            status = obj.get("status", 0)
            if status not in INFORMATIVE:
                continue
            url = obj.get("url", "")
            location = ""
            headers = obj.get("headers", {}) or {}
            for k, v in headers.items():
                if k.lower() == "location":
                    location = v
                    break
            redirect_flag = ""
            if location and 300 <= status < 400:
                redirect_flag = _redirect_note(url, location)
            key = (url, status)
            if key in seen:
                continue
            seen.add(key)
            findings.append({
                "url": url,
                "status": status,
                "length": obj.get("content_length", ""),
                "words": obj.get("word_count", ""),
                "lines": obj.get("line_count", ""),
                "redirect_to": location,
                "note": redirect_flag,
            })
    findings.sort(key=lambda f: (f["status"], f["url"]))
    return findings

def _redirect_note(url: str, location: str) -> str:
    """Describe a redirect: off-host (leaves the domain) or to an auth/login area."""
    from urllib.parse import urljoin
    src = urlparse(url)
    dest_abs = location if "://" in location else urljoin(url, location)
    dest = urlparse(dest_abs)
    if dest.netloc and dest.netloc.lower() != src.netloc.lower():
        return "off-host redirect"
    low = (dest.path or "").lower()
    if any(k in low for k in ("login", "signin", "sign-in", "auth", "sso",
                              "account", "admin", "portal", "dashboard")):
        return "redirect to auth/private area"
    return "redirect (same host)"

def feroxbuster_403_hotspots(outdir: Path) -> list[dict]:
    """Tally 403 responses per parent directory from feroxbuster and ffuf output."""
    from urllib.parse import urlparse
    counts: dict[str, int] = {}
    examples: dict[str, str] = {}

    def _tally(url: str):
        if not url:
            return
        try:
            p = urlparse(url)
            path = p.path or "/"
            parent = path.rsplit("/", 1)[0] or "/"
            dirkey = f"{p.scheme}://{p.netloc}{parent}"
        except Exception:  # noqa: BLE001
            dirkey = url
        counts[dirkey] = counts.get(dirkey, 0) + 1
        examples.setdefault(dirkey, url)

    for jf in sorted(glob.glob(str(outdir / "feroxbuster_*.json"))):
        for line in Path(jf).read_text(errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if obj.get("type") == "response" and obj.get("status") == 403:
                _tally(obj.get("url", ""))

    for jf in sorted(glob.glob(str(outdir / "ffuf_*.json"))):
        try:
            data = json.loads(Path(jf).read_text(errors="replace"))
        except (ValueError, OSError):
            continue
        for r in data.get("results", []) or []:
            if r.get("status") == 403:
                _tally(r.get("url", ""))

    rows = [{"directory": d, "count_403": c, "example": examples.get(d, "")}
            for d, c in counts.items()]
    rows.sort(key=lambda r: (-r["count_403"], r["directory"]))
    return rows

def add_nomore403_sheet(wb, outdir):
    """Add a '403 Bypasses' sheet from nomore403 results."""
    outdir = Path(outdir)
    try:
        from .nomore403_tool import solve_results
    except ImportError:
        return None
    jsonl = outdir / "nomore403.jsonl"
    findings = solve_results(jsonl)
    if not findings:
        return None
    ws = wb.create_sheet("403 Bypasses")
    ws.sheet_properties.tabColor = "B91C1C"
    headers = ["URL", "Transition", "Score", "Technique", "Payload/Item",
               "Why", "Replay (curl)"]
    for c, name in enumerate(headers, 1):
        cell = ws.cell(row=1, column=c, value=name)
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL
        cell.alignment = Alignment(horizontal="left", vertical="center")
    ws.freeze_panes = "A2"
    for f in findings:
        ws.append(f.as_row())
    for rrow in ws.iter_rows(min_row=2):
        for cell in rrow:
            cell.font = BODY_FONT
    for c, w in ((1, 50), (2, 14), (3, 12), (4, 18), (5, 34), (6, 40), (7, 70)):
        ws.column_dimensions[ws.cell(row=1, column=c).column_letter].width = w
    return ws

def add_shodan_sheet(wb, outdir):
    """Add a 'Shodan (passive)' sheet from the enrichment CSV."""
    outdir = Path(outdir)
    csv_path = outdir / "shodan_enrichment.csv"
    if not csv_path.is_file():
        return None
    import csv as _csv
    rows = []
    with open(csv_path, newline="", encoding="utf-8", errors="replace") as f:
        reader = _csv.reader(f)
        header = next(reader, None)
        for r in reader:
            rows.append(r)
    if not rows:
        return None
    ws = wb.create_sheet("Shodan (passive)")
    hdr = header or ["IP", "Ports", "Vulns (CVE)", "CPEs", "Hostnames", "Tags",
                     "Org", "OS", "Products", "Source"]
    for c, name in enumerate(hdr, 1):
        cell = ws.cell(row=1, column=c, value=name)
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL
        cell.alignment = Alignment(horizontal="left", vertical="center")
    ws.freeze_panes = "A2"
    for r in rows:
        ws.append(r)
        if len(r) >= 3 and r[2].strip():
            for cell in ws[ws.max_row]:
                cell.font = Font(name=FONT, size=FONT_SIZE, bold=True, color="B91C1C")
    for rrow in ws.iter_rows(min_row=2):
        for cell in rrow:
            if not cell.font or cell.font.color is None:
                cell.font = BODY_FONT
    for c, w in ((1, 16), (2, 22), (3, 30), (4, 34), (5, 30), (6, 16),
                 (7, 20), (8, 12), (9, 30), (10, 12)):
        ws.column_dimensions[ws.cell(row=1, column=c).column_letter].width = w
    return ws

def add_takeover_sheet(wb, outdir):
    """Add a 'Subdomain Takeovers' sheet from the nuclei takeover passes."""
    outdir = Path(outdir)
    try:
        from .takeover import solve_takeover
    except ImportError:
        return None
    findings = solve_takeover(outdir)
    if not findings:
        return None
    ws = wb.create_sheet("Subdomain Takeovers")
    ws.sheet_properties.tabColor = "B91C1C"
    headers = ["Subdomain", "Service", "Template", "Severity", "Matched At"]
    for c, name in enumerate(headers, 1):
        cell = ws.cell(row=1, column=c, value=name)
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL
        cell.alignment = Alignment(horizontal="left", vertical="center")
    ws.freeze_panes = "A2"
    for f in findings:
        ws.append(f.as_row())
    for rrow in ws.iter_rows(min_row=2):
        for cell in rrow:
            cell.font = BODY_FONT
    for c, w in ((1, 40), (2, 26), (3, 30), (4, 12), (5, 50)):
        ws.column_dimensions[ws.cell(row=1, column=c).column_letter].width = w
    return ws

def add_httpx_sheet(wb, outdir):
    """Raw httpx output tab: url, status, title, webserver, tech, cdn."""
    outdir = Path(outdir)
    try:
        from .prospect import solve_httpx
    except ImportError:
        return None
    rows = solve_httpx(outdir / "httpx_output.jsonl")
    if not rows:
        return None
    ws = wb.create_sheet("httpx")
    headers = ["URL", "Status", "Title", "Web Server", "Tech", "CDN"]
    for c, name in enumerate(headers, 1):
        cell = ws.cell(row=1, column=c, value=name)
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL
        cell.alignment = Alignment(horizontal="left", vertical="center")
    ws.freeze_panes = "A2"
    for r in rows:
        ws.append([r["url"], r["status"], r["title"], r["webserver"],
                   r["tech"], r["cdn"]])
    for rrow in ws.iter_rows(min_row=2):
        for cell in rrow:
            cell.font = BODY_FONT
    for c, w in ((1, 55), (2, 8), (3, 40), (4, 22), (5, 40), (6, 16)):
        ws.column_dimensions[ws.cell(row=1, column=c).column_letter].width = w
    return ws

def add_waf_cdn_sheet(wb, outdir):
    """WAF & CDN sheet: the WAF/CDN provider per host."""
    try:
        from .waf_surface import merge_waf
    except ImportError:
        return None
    rows = merge_waf(Path(outdir))
    if not rows:
        return None
    ws = wb.create_sheet("WAF & CDN")
    headers = ["Host", "WAF / CDN", "Type", "Source(s)", "Note"]
    for c, name in enumerate(headers, 1):
        cell = ws.cell(row=1, column=c, value=name)
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL
        cell.alignment = Alignment(horizontal="left", vertical="center")
    ws.freeze_panes = "A2"
    for r in rows:
        ws.append([r["host"], r["vendors"], r["type"], r["sources"], r["note"]])
    for rrow in ws.iter_rows(min_row=2):
        for cell in rrow:
            cell.font = BODY_FONT
    for c, w in ((1, 45), (2, 28), (3, 10), (4, 24), (5, 42)):
        ws.column_dimensions[ws.cell(row=1, column=c).column_letter].width = w
    return ws

def _raw_lines_sheet(wb, outdir, filename, sheetname, header):
    """Generic: dump a raw one-URL-per-line file into its own tab."""
    outdir = Path(outdir)
    f = outdir / filename
    if not f.is_file():
        return None
    lines = [l.strip() for l in f.read_text(errors="replace").splitlines() if l.strip()]
    if not lines:
        return None
    ws = wb.create_sheet(sheetname)
    cell = ws.cell(row=1, column=1, value=header)
    cell.font = HEADER_FONT
    cell.fill = HEADER_FILL
    ws.freeze_panes = "A2"
    for u in lines:
        ws.append([u])
    for rrow in ws.iter_rows(min_row=2):
        for cell in rrow:
            cell.font = BODY_FONT
    ws.column_dimensions["A"].width = 90
    return ws

def add_katana_sheet(wb, outdir):
    """Raw katana crawl output tab."""
    return _raw_lines_sheet(wb, outdir, "katana_output.txt", "katana",
                            "Crawled URL (katana)")

def add_gau_sheet(wb, outdir):
    """Raw gau historical-URL output tab."""
    return _raw_lines_sheet(wb, outdir, "gau_output.txt", "gau",
                            "Historical URL (gau)")

def add_feroxbuster_403_hotspots_sheet(wb, outdir):
    """Add a '403 Hotspots' sheet: directories ranked by 403 count."""
    outdir = Path(outdir)
    hotspots = feroxbuster_403_hotspots(outdir)
    if not hotspots:
        return None
    ws = wb.create_sheet("403 Hotspots")
    headers = ["Directory", "403 Count", "Example URL", "Note"]
    for c, name in enumerate(headers, 1):
        cell = ws.cell(row=1, column=c, value=name)
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL
        cell.alignment = Alignment(horizontal="left", vertical="center")
    ws.freeze_panes = "A2"
    for h in hotspots:
        note = ("heavy 403s, candidate for manual bypass testing"
                if h["count_403"] >= 10 else "")
        ws.append([h["directory"], h["count_403"], h["example"], note])
    for rrow in ws.iter_rows(min_row=2):
        for cell in rrow:
            cell.font = BODY_FONT
    for c, w in ((1, 60), (2, 11), (3, 60), (4, 44)):
        ws.column_dimensions[ws.cell(row=1, column=c).column_letter].width = w
    return ws

def add_feroxbuster_sheet(wb, outdir):
    """Add a 'Feroxbuster' findings sheet: informative responses + redirects."""
    outdir = Path(outdir)
    findings = feroxbuster_findings(outdir)
    headers = ["URL", "Status", "Length", "Words", "Lines", "Redirect To", "Note"]
    ws = wb.create_sheet("Feroxbuster")
    for c, name in enumerate(headers, 1):
        cell = ws.cell(row=1, column=c, value=name)
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL
        cell.alignment = Alignment(horizontal="left", vertical="center")
    ws.freeze_panes = "A2"
    for f in findings:
        ws.append([f["url"], f["status"], f["length"], f["words"], f["lines"],
                   f["redirect_to"], f["note"]])
    for rrow in ws.iter_rows(min_row=2):
        for cell in rrow:
            cell.font = BODY_FONT
    widths = [60, 8, 9, 8, 8, 50, 26]
    for c, w in enumerate(widths, 1):
        ws.column_dimensions[ws.cell(row=1, column=c).column_letter].width = w
    return ws

def add_apiroute_sheet(wb, outdir):
    """Add an 'API Routes' sheet: the live API routes apiroute reported, by score."""
    from .apiroute_tool import apiroute_findings
    outdir = Path(outdir)
    rows = apiroute_findings(outdir)
    headers = ["Target", "Method", "Path", "Status", "Length", "Signal", "Score"]
    ws = wb.create_sheet("API Routes")
    for c, name in enumerate(headers, 1):
        cell = ws.cell(row=1, column=c, value=name)
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL
        cell.alignment = Alignment(horizontal="left", vertical="center")
    ws.freeze_panes = "A2"
    for r in rows:
        ws.append([r["target"], r["method"], r["path"], r["status"],
                   r["length"], r["signal"], r["score"]])
    for rrow in ws.iter_rows(min_row=2):
        for cell in rrow:
            cell.font = BODY_FONT
    widths = [34, 8, 46, 8, 9, 26, 8]
    for c, w in enumerate(widths, 1):
        ws.column_dimensions[ws.cell(row=1, column=c).column_letter].width = w
    return ws

def add_vhostfinder_sheet(wb, outdir):
    """Add a 'Virtual Hosts' sheet: distinct vhosts found by Host/SNI fuzzing."""
    from .vhostfinder_tool import vhostfinder_findings
    outdir = Path(outdir)
    rows = vhostfinder_findings(outdir)
    headers = ["Target", "Virtual Host", "Scheme", "Port", "Status",
               "Length", "Similarity", "Protocol", "Reason"]
    ws = wb.create_sheet("Virtual Hosts")
    for c, name in enumerate(headers, 1):
        cell = ws.cell(row=1, column=c, value=name)
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL
        cell.alignment = Alignment(horizontal="left", vertical="center")
    ws.freeze_panes = "A2"
    for r in rows:
        ws.append([r["ip"], r["host"], r["scheme"], r["port"], r["status"],
                   r["content_length"], r["similarity"],
                   r["negotiated_protocol"], r["reason"]])
    for rrow in ws.iter_rows(min_row=2):
        for cell in rrow:
            cell.font = BODY_FONT
    widths = [28, 34, 8, 6, 8, 9, 11, 10, 30]
    for c, w in enumerate(widths, 1):
        ws.column_dimensions[ws.cell(row=1, column=c).column_letter].width = w
    return ws

def add_favicon_sheet(wb, outdir):
    """Add a 'Favicon Pivot' sheet: per-host favicon hash + Shodan query."""
    from .favicon_tool import favicon_findings
    outdir = Path(outdir)
    rows = favicon_findings(outdir)
    headers = ["URL", "Favicon Hash (mmh3)", "Shodan Pivot Query"]
    ws = wb.create_sheet("Favicon Pivot")
    for c, name in enumerate(headers, 1):
        cell = ws.cell(row=1, column=c, value=name)
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL
        cell.alignment = Alignment(horizontal="left", vertical="center")
    ws.freeze_panes = "A2"
    for r in rows:
        ws.append([r["url"], r["favicon_hash"], r["shodan_query"]])
    for rrow in ws.iter_rows(min_row=2):
        for cell in rrow:
            cell.font = BODY_FONT
    widths = [60, 22, 40]
    for c, w in enumerate(widths, 1):
        ws.column_dimensions[ws.cell(row=1, column=c).column_letter].width = w
    return ws

def add_apispec_sheet(wb, outdir):
    """Add an 'API Spec Endpoints' sheet: documented endpoints parsed from any
    discovered OpenAPI/Swagger spec."""
    from .apispec_tool import apispec_findings
    outdir = Path(outdir)
    rows = apispec_findings(outdir)
    headers = ["Origin", "Spec Path", "Method", "Endpoint", "Path Params", "Content-Type"]
    ws = wb.create_sheet("API Spec Endpoints")
    for c, name in enumerate(headers, 1):
        cell = ws.cell(row=1, column=c, value=name)
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL
        cell.alignment = Alignment(horizontal="left", vertical="center")
    ws.freeze_panes = "A2"
    for r in rows:
        ws.append([r["origin"], r["spec_path"], r["method"], r["endpoint"],
                   r["path_params"], r["content_type"]])
    for rrow in ws.iter_rows(min_row=2):
        for cell in rrow:
            cell.font = BODY_FONT
    widths = [30, 22, 8, 46, 20, 22]
    for c, w in enumerate(widths, 1):
        ws.column_dimensions[ws.cell(row=1, column=c).column_letter].width = w
    return ws

def add_graphql_sheet(wb, outdir):
    """Add a 'GraphQL' sheet: endpoints with open introspection + schema size."""
    from .graphql_tool import graphql_findings
    outdir = Path(outdir)
    rows = graphql_findings(outdir)
    headers = ["Origin", "Path", "Introspection Open", "Type Count",
               "Query Type", "Mutation Type", "Subscription Type"]
    ws = wb.create_sheet("GraphQL")
    for c, name in enumerate(headers, 1):
        cell = ws.cell(row=1, column=c, value=name)
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL
        cell.alignment = Alignment(horizontal="left", vertical="center")
    ws.freeze_panes = "A2"
    for r in rows:
        ws.append([r["origin"], r["path"], r["introspection_open"],
                   r["type_count"], r["query_type"], r["mutation_type"],
                   r["subscription_type"]])
    for rrow in ws.iter_rows(min_row=2):
        for cell in rrow:
            cell.font = BODY_FONT
    widths = [30, 16, 18, 11, 16, 16, 18]
    for c, w in enumerate(widths, 1):
        ws.column_dimensions[ws.cell(row=1, column=c).column_letter].width = w
    return ws

def add_nuclei_network_sheet(wb, outdir):
    """Add a 'Nuclei Network' sheet: findings from the -type tcp auth_surface pass."""
    from .nuclei_network_tool import nuclei_network_findings
    outdir = Path(outdir)
    rows = nuclei_network_findings(outdir)
    headers = ["Template ID", "Name", "Severity", "Type", "Host", "Matched At"]
    ws = wb.create_sheet("Nuclei Network")
    for c, name in enumerate(headers, 1):
        cell = ws.cell(row=1, column=c, value=name)
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL
        cell.alignment = Alignment(horizontal="left", vertical="center")
    ws.freeze_panes = "A2"
    for r in rows:
        ws.append([r["template_id"], r["name"], r["severity"], r["type"],
                   r["host"], r["matched_at"]])
    for rrow in ws.iter_rows(min_row=2):
        for cell in rrow:
            cell.font = BODY_FONT
    widths = [34, 34, 10, 8, 26, 40]
    for c, w in enumerate(widths, 1):
        ws.column_dimensions[ws.cell(row=1, column=c).column_letter].width = w
    return ws

def add_apiproto_sheet(wb, outdir):
    """Add an 'API Protocols' sheet: SOAP/OData/JSON-RPC endpoints parsed."""
    from .apiproto_tool import apiproto_findings
    outdir = Path(outdir)
    rows = apiproto_findings(outdir)
    headers = ["Protocol", "Origin", "Endpoint", "Detail"]
    ws = wb.create_sheet("API Protocols")
    for c, name in enumerate(headers, 1):
        cell = ws.cell(row=1, column=c, value=name)
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL
        cell.alignment = Alignment(horizontal="left", vertical="center")
    ws.freeze_panes = "A2"
    for r in rows:
        ws.append([r["protocol"], r["origin"], r["endpoint"], r["detail"]])
    for rrow in ws.iter_rows(min_row=2):
        for cell in rrow:
            cell.font = BODY_FONT
    widths = [12, 32, 24, 70]
    for c, w in enumerate(widths, 1):
        ws.column_dimensions[ws.cell(row=1, column=c).column_letter].width = w
    return ws

def add_grpc_sheet(wb, outdir):
    """Add a 'Possible gRPC' sheet: flagged native-gRPC ports (not probed)."""
    from .apiproto_tool import grpc_findings
    outdir = Path(outdir)
    rows = grpc_findings(outdir)
    headers = ["Host", "Port", "Service", "Reason (flagged, not probed)"]
    ws = wb.create_sheet("Possible gRPC")
    for c, name in enumerate(headers, 1):
        cell = ws.cell(row=1, column=c, value=name)
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL
        cell.alignment = Alignment(horizontal="left", vertical="center")
    ws.freeze_panes = "A2"
    for r in rows:
        ws.append([r["host"], r["port"], r["service"], r["reason"]])
    for rrow in ws.iter_rows(min_row=2):
        for cell in rrow:
            cell.font = BODY_FONT
    widths = [28, 8, 16, 48]
    for c, w in enumerate(widths, 1):
        ws.column_dimensions[ws.cell(row=1, column=c).column_letter].width = w
    return ws

def sshaudit_findings(outdir: Path) -> list[dict]:
    """Parse ssh-audit JSON files into recommendation rows.

    The jtesta ssh-audit JSON includes a 'recommendations' structure (and CVE
    data). Recommendations are grouped by action (append/remove) and severity.
    We flatten into rows: endpoint, action, algorithm-type, algorithm, note.
    Tolerant of schema variation across versions.
    """
    rows: list[dict] = []
    for jf in sorted(glob.glob(str(outdir / "sshaudit_*.json"))):
        try:
            data = json.loads(Path(jf).read_text())
        except (json.JSONDecodeError, FileNotFoundError):
            continue
        endpoint = ""
        if isinstance(data, dict):
            endpoint = data.get("target", "") or ""
        if not endpoint:
            endpoint = Path(jf).stem[len("sshaudit_"):].replace("_", ":")

        recs = data.get("recommendations") if isinstance(data, dict) else None
        if recs:
            rows.extend(_flatten_recs(endpoint, recs))

        cves = data.get("cves") if isinstance(data, dict) else None
        if isinstance(cves, list):
            for c in cves:
                if isinstance(c, dict):
                    rows.append({
                        "endpoint": endpoint, "action": "CVE",
                        "alg_type": c.get("name", ""), "algorithm": "",
                        "note": f"CVSS {c.get('cvssv2','?')}: {c.get('description','')}",
                    })
    return rows

def _flatten_recs(endpoint: str, recs) -> list[dict]:
    """Flatten ssh-audit recommendations into rows, tolerant of shape.

    Common shape: {"critical"|"warning"|"informational": {
        "del"|"add"|"chg": {"kex"|"key"|"enc"|"mac": {algname: [notes]}}}}
    """
    out = []
    if not isinstance(recs, dict):
        return out

    def walk(node, severity, action):
        if isinstance(node, dict):
            for k, v in node.items():
                if k in ("del", "add", "chg"):
                    walk(v, severity, {"del": "remove", "add": "append",
                                       "chg": "change"}[k])
                elif k in ("kex", "key", "enc", "mac"):
                    if isinstance(v, dict):
                        for alg, notes in v.items():
                            note = ""
                            if isinstance(notes, list):
                                note = "; ".join(str(n) for n in notes)
                            elif notes:
                                note = str(notes)
                            out.append({
                                "endpoint": endpoint,
                                "action": action or "",
                                "alg_type": k,
                                "algorithm": alg,
                                "note": (f"[{severity}] " if severity else "") + note,
                            })
                    elif isinstance(v, list):
                        for alg in v:
                            if isinstance(alg, dict):
                                name = alg.get("name", "") or ""
                                notes = str(alg.get("notes", "") or "")
                            else:
                                name, notes = str(alg), ""
                            note = (f"[{severity}] " if severity else "") + notes
                            out.append({"endpoint": endpoint, "action": action or "",
                                        "alg_type": k, "algorithm": name,
                                        "note": note.strip()})
                else:
                    walk(v, k if k in ("critical", "warning", "informational") else severity, action)

    walk(recs, "", "")
    return out

def add_sshaudit_sheet(wb, outdir):
    """SSH-Audit sheet: hosts with SSH (port 22) open listed at the TOP, then the
    raw per-endpoint audit recommendations below."""
    outdir = Path(outdir)
    rows = sshaudit_findings(outdir)
    ws = wb.create_sheet("SSH-Audit")

    ssh_hosts = set()
    try:
        for r in (imbibe_hosts(outdir) if (outdir / "results.json").exists() else []):
            svc = (r.get("service") or "").lower()
            if r.get("port") == 22 or "ssh" in svc:
                ssh_hosts.add(f"{r.get('hostnames') or r.get('ip')}:{r.get('port')}")
    except Exception as e:  # noqa: BLE001
        print(f"[scan_summary] SSH-host collection failed: {e}")
    r_i = 1
    hdr = ws.cell(row=r_i, column=1, value="Hosts with SSH open")
    hdr.font = HEADER_FONT
    hdr.fill = HEADER_FILL
    r_i += 1
    if ssh_hosts:
        for h in sorted(ssh_hosts):
            ws.cell(row=r_i, column=1, value=h).font = BODY_FONT
            r_i += 1
    else:
        ws.cell(row=r_i, column=1, value="(none detected from scan data)").font = BODY_FONT
        r_i += 1
    r_i += 2

    headers = ["Endpoint", "Action", "Algorithm Type", "Algorithm", "Note"]
    for c, name in enumerate(headers, 1):
        cell = ws.cell(row=r_i, column=c, value=name)
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL
        cell.alignment = Alignment(horizontal="left", vertical="center")
    r_i += 1
    action_order = {"remove": 0, "change": 1, "append": 2, "CVE": 3}
    rows.sort(key=lambda r: (r["endpoint"], action_order.get(r["action"], 9),
                             r["alg_type"], r["algorithm"]))
    for r in rows:
        for c, key in enumerate(["endpoint", "action", "alg_type", "algorithm", "note"], 1):
            ws.cell(row=r_i, column=c, value=r[key]).font = BODY_FONT
        r_i += 1
    widths = [24, 10, 16, 36, 50]
    for c, w in enumerate(widths, 1):
        ws.column_dimensions[ws.cell(row=1, column=c).column_letter].width = w
    return ws


def _sshaudit_by_hostport(outdir):
    """Map 'host:port' -> SSH-audit finding labels, for the External Attack
    Surface grid. ssh-audit targets SSH, so a port-less endpoint is keyed :22."""
    from collections import defaultdict
    out = defaultdict(list)
    try:
        for r in sshaudit_findings(outdir):
            ep = str(r.get("endpoint", "")).strip()
            if not ep:
                continue
            if ":" not in ep:
                ep = ep + ":22"
            act = str(r.get("action", "") or "")
            at = str(r.get("alg_type", "") or "")
            alg = str(r.get("algorithm", "") or "")
            label = " ".join(x for x in (f"[{act}]" if act else "", at, alg) if x).strip()
            if label:
                out[ep].append(label)
    except Exception as e:  # noqa: BLE001
        print(f"[scan_summary] sshaudit-by-hostport failed: {e}")
    return out


def _security_headers_by_hostport(outdir):
    """From nmap http-headers (in results.json scripts, which imbibe_hosts
    drops), list the standard security headers MISSING per ip:port. Only rows
    where header data was actually captured get an entry, so a blank cell means
    'not probed', not 'secure'."""
    import json as _json
    out = {}
    rj = Path(outdir) / "results.json"
    if not rj.is_file():
        return out
    try:
        data = _json.loads(rj.read_text(errors="replace"))
    except Exception:  # noqa: BLE001
        return out
    if not isinstance(data, dict):
        return out
    wanted = [
        ("strict-transport-security", "HSTS"),
        ("content-security-policy", "CSP"),
        ("x-frame-options", "X-Frame-Options"),
        ("x-content-type-options", "X-Content-Type-Options"),
        ("referrer-policy", "Referrer-Policy"),
        ("permissions-policy", "Permissions-Policy"),
    ]
    for ip, hostdata in data.items():
        if not isinstance(hostdata, dict):
            continue
        for svc in (hostdata.get("services") or []):
            if not isinstance(svc, dict):
                continue
            scripts = svc.get("scripts") or {}
            blob = str(scripts.get("http-headers", "") or "") if isinstance(scripts, dict) else ""
            if not blob:
                continue
            low = blob.lower()
            missing = [label for key, label in wanted if key not in low]
            out[f"{ip}:{svc.get('port')}"] = (
                ["missing " + m for m in missing] if missing else ["all present"])
    return out


def _retirejs_by_host(outdir):
    """Map target-host -> retire.js finding labels, read from each
    <outdir>/<host>/js/retirejs_findings.json (host = the target dir name)."""
    import json as _json
    from collections import defaultdict
    out = defaultdict(list)
    for ff in Path(outdir).glob("*/js/retirejs_findings.json"):
        host = ff.parent.parent.name.lower()
        try:
            data = _json.loads(ff.read_text(errors="replace"))
        except ValueError:
            continue
        entries = data.get("data") if isinstance(data, dict) else data
        for entry in entries or []:
            if not isinstance(entry, dict):
                continue
            for result in entry.get("results", []) or []:
                comp = result.get("component", "")
                ver = result.get("version", "")
                sev = ""
                for vuln in result.get("vulnerabilities", []) or []:
                    sev = (vuln.get("severity", "") or "").upper()
                    break
                label = ((f"[{sev}] " if sev else "") + f"{comp} {ver}".strip()).strip()
                if label:
                    out[host].append(label)
    for h in list(out):
        seen, uniq = set(), []
        for lbl in out[h]:
            if lbl not in seen:
                seen.add(lbl)
                uniq.append(lbl)
        out[h] = uniq
    return out

def add_subdomain_inventory_sheet(wb, outdir):
    """The full raw subdomain list as enumeration produced it."""
    from pathlib import Path
    outdir = Path(outdir)
    lines = []
    raw_candidates = (list(outdir.glob("subdomains_*.subfinder.txt"))
                      + list(outdir.glob("subdomains_*.raw.txt"))
                      + list(outdir.glob("subdomains_*.raw.csv")))
    seen = set()
    for p in raw_candidates:
        is_csv = p.suffix == ".csv"
        try:
            for ln in p.read_text(errors="replace").splitlines():
                s = ln.strip()
                if not s:
                    continue
                if is_csv:
                    host = s.split(",", 1)[0].strip().lower()
                    if not host or host == "subdomain":
                        continue
                else:
                    host = s.lower()
                if host and host not in seen:
                    seen.add(host)
                    lines.append(host)
        except OSError:
            continue
    if not lines:
        return
    ws = wb.create_sheet("Subdomains (Raw)")
    hdr = ws.cell(row=1, column=1, value="Subdomain (raw enumeration, full list)")
    hdr.font = HEADER_FONT
    hdr.fill = HEADER_FILL
    for i, ln in enumerate(sorted(lines), start=2):
        ws.cell(row=i, column=1, value=ln).font = BODY_FONT
    ws.column_dimensions["A"].width = 60
    ws.freeze_panes = "A2"

def add_nessus_vs_nmap_sheet(wb, nmap_results: dict, nessus_rich: dict,
                             nessus_used: bool):
    """Side-by-side Nessus vs nmap per IP:port."""
    ws = wb.create_sheet("Nessus vs nmap")
    headers = ["Source", "FQDN", "IP", "Port", "Protocol", "nmap Service",
               "Nessus Service", "Nessus Findings", "Validate With",
               "Plugin Output", "CVE", "CVSS v3.1"]
    for c, h in enumerate(headers, start=1):
        cell = ws.cell(row=1, column=c, value=h)
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL
        cell.alignment = Alignment(horizontal="left", vertical="center")

    nmap_ports = {}
    for ip, info in (nmap_results or {}).items():
        fqdns = ", ".join(info.get("hostnames", []) or [])
        svc_by_port = {}
        for s in info.get("services", []) or []:
            svc_by_port[int(s.get("port", 0))] = s.get("service", "")
        for p in filter(None, str(info.get("open_ports", "")).split(",")):
            try:
                port = int(p)
            except ValueError:
                continue
            nmap_ports[(ip, port)] = (fqdns, svc_by_port.get(port, ""))

    nessus_ports = {}
    for ip, h in (nessus_rich or {}).items():
        for (proto, port), pd in h.get("ports", {}).items():
            nessus_ports[(ip, port)] = (h, pd)

    all_keys = sorted(set(nmap_ports) | set(nessus_ports),
                      key=lambda k: (k[0], k[1]))

    for (ip, port) in all_keys:
        in_nmap = (ip, port) in nmap_ports
        in_ness = (ip, port) in nessus_ports
        if in_nmap and in_ness:
            source = "(Ns)(Ng)"
        elif in_ness:
            source = "(Ns)"
        else:
            source = "(Ng)"

        fqdn = nmap_svc = ""
        if in_nmap:
            fqdn, nmap_svc = nmap_ports[(ip, port)]
        if in_ness:
            h, pd = nessus_ports[(ip, port)]
            if not fqdn:
                fqdn = ", ".join(h.get("hostnames", []) or [])
            proto = pd.get("protocol", "TCP")
            ness_svc = pd.get("service", "")
            findings = "\n".join(pd.get("findings", []))
            output = "\n".join(pd.get("outputs", []))
            cves = ", ".join(sorted(set(pd.get("cves", []))))
            cvss = ", ".join(sorted(set(pd.get("cvss3", []))))
            from .concordance import solve_finding_line, validator_for
            vset = []
            for f in pd.get("findings", []):
                pid, pname = solve_finding_line(f)
                v = validator_for(pid, pname)
                if v not in vset:
                    vset.append(v)
            validate_with = ", ".join(vset) if vset else ""
        else:
            proto = "TCP"
            if not nessus_used:
                ness_svc = findings = output = cves = cvss = "N"
                validate_with = "N"
            else:
                ness_svc = findings = output = cves = cvss = "NEW!!!"
                validate_with = ""

        ws.append([source, fqdn, ip, port, proto, nmap_svc,
                   ness_svc, findings, validate_with, output, cves, cvss])

    widths = [10, 26, 16, 7, 9, 14, 14, 50, 16, 50, 22, 10]
    for i, w in enumerate(widths, start=1):
        ws.column_dimensions[ws.cell(row=1, column=i).column_letter].width = w
    ws.freeze_panes = "A2"
    for r in range(2, ws.max_row + 1):
        for col in (8, 10):
            ws.cell(row=r, column=col).alignment = Alignment(
                wrap_text=True, vertical="top")

def add_severity_matrix_sheet(wb, nessus_rich: dict):
    """Host x severity counts (Low/Medium/High/Critical)."""
    ws = wb.create_sheet("Severity Matrix")
    headers = ["Host", "Low", "Medium", "High", "Critical", "Total"]
    for c, h in enumerate(headers, start=1):
        cell = ws.cell(row=1, column=c, value=h)
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL

    for ip, h in sorted((nessus_rich or {}).items()):
        counts = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
        for pd in h.get("ports", {}).values():
            for f in pd.get("findings", []):
                for sev in counts:
                    if f"-{sev}-" in f:
                        counts[sev] += 1
        total = sum(counts.values())
        if total == 0:
            continue
        ws.append([ip, counts["Low"], counts["Medium"], counts["High"],
                   counts["Critical"], total])
    for i, w in enumerate([20, 8, 10, 8, 10, 8], start=1):
        ws.column_dimensions[ws.cell(row=1, column=i).column_letter].width = w
    ws.freeze_panes = "A2"

def coagula_live_url_list(web_probes) -> list[str]:
    """Unique, live, non-redirecting web URLs."""
    urls, seen = [], set()
    for p in web_probes:
        if not (p.scheme and p.status is not None):
            continue
        if p.is_redirect:
            continue
        u = p.url or coagula_web_url(p.scheme, p.host, p.port)
        if u not in seen:
            seen.add(u)
            urls.append(u)
    return sorted(urls)

_SHEET_ROW_CAP = 1_000_000         # stay under Excel's row ceiling

def add_live_urls_sheet(wb, urls: list[str]):
    """Add a 'Live URLs (Burp)' tab: one live, non-redirecting URL per row."""
    ws = wb.create_sheet("Live URLs (Burp)")
    cell = ws.cell(row=1, column=1, value="Live Web URL (proxy into Burp/ZAP)")
    cell.font = HEADER_FONT
    cell.fill = HEADER_FILL
    cell.alignment = Alignment(horizontal="left", vertical="center")
    capped = urls[:_SHEET_ROW_CAP]
    for i, u in enumerate(capped, start=2):
        c = ws.cell(row=i, column=1, value=u)
        c.font = BODY_FONT
    if len(urls) > len(capped):
        ws.cell(row=len(capped) + 2, column=1,
                value=f"[truncated: {len(urls) - len(capped)} more URL(s) "
                      f"over the {_SHEET_ROW_CAP}-row cap; see *_live_urls.txt]")
    ws.column_dimensions["A"].width = 60
    ws.freeze_panes = "A2"

def coagula_web_hosts_at_a_glance(web_probes, outdir) -> list[str]:
    """Fold probe live URLs and httpx discovered URLs into one deduplicated list."""
    from pathlib import Path as _P
    seen, out = set(), []
    for p in (web_probes or []):
        if not (p.scheme and p.status is not None) or p.is_redirect:
            continue
        u = p.url or coagula_web_url(p.scheme, p.host, p.port)
        if u and u not in seen:
            seen.add(u)
            out.append(u)
    try:
        from .prospect import solve_httpx
        for r in solve_httpx(_P(outdir) / "httpx_output.jsonl"):
            u = r.get("url", "")
            if u and u not in seen:
                seen.add(u)
                out.append(u)
    except Exception as e:  # noqa: BLE001
        print(f"[scan_summary] web-hosts httpx collection failed: {e}")
    return sorted(out)

def add_web_hosts_glance_sheet(wb, web_probes, outdir):
    """A deduplicated 'Web Hosts (At a Glance)' tab folding probe + httpx."""
    urls = coagula_web_hosts_at_a_glance(web_probes, outdir)
    if not urls:
        return None
    ws = wb.create_sheet("Web Hosts (At a Glance)")
    cell = ws.cell(row=1, column=1, value="Live Web Host (probe + httpx, deduped)")
    cell.font = HEADER_FONT
    cell.fill = HEADER_FILL
    cell.alignment = Alignment(horizontal="left", vertical="center")
    for i, u in enumerate(urls, start=2):
        ws.cell(row=i, column=1, value=u).font = BODY_FONT
    ws.column_dimensions["A"].width = 70
    ws.freeze_panes = "A2"
    return ws

def add_hosts_by_port_sheet(wb, outdir):
    """Add a 'Hosts by Port' sheet listing hosts with each open port, grouped by IP."""
    from pathlib import Path as _P

    outdir = _P(outdir)
    port_map: dict[tuple[str, int], dict[str, set]] = {}

    def _add(proto, port, ip, fqdns):
        try:
            port = int(port)
        except (TypeError, ValueError):
            return
        if not port or not ip:
            return
        proto = (proto or "tcp").lower()
        proto = "udp" if proto == "udp" else "tcp"
        d = port_map.setdefault((proto, port), {})
        s = d.setdefault(str(ip), set())
        for f in (fqdns or []):
            if f and str(f).strip() and str(f) != str(ip):
                s.add(str(f).strip())

    rj = outdir / "results.json"
    if rj.exists():
        try:
            data = json.loads(rj.read_text())
            for addr, info in data.items():
                hns = info.get("hostnames", []) or []
                for svc in info.get("services", []):
                    extra = [svc.get("hostname")] if svc.get("hostname") else []
                    _add("tcp", svc.get("port", 0), addr, hns + extra)
        except (ValueError, OSError):
            pass

    try:
        from . import nessus_import
        nfiles = []
        try:
            from . import aspect as runmode
            nfiles = list(runmode.answer("nessus_files", []) or [])
        except Exception:  # noqa: BLE001
            nfiles = []
        if not nfiles:
            nfiles = [str(p) for p in outdir.rglob("*.nessus")]
        if nfiles:
            rich = (nessus_import.imbibe_multi(nfiles) if len(nfiles) > 1
                    else nessus_import.load(nfiles[0]))
            for ip, h in rich.items():
                if not (h.get("ports") or {}):
                    continue
                hns = h.get("hostnames", []) or []
                for (proto, port) in h.get("ports", {}).keys():
                    _add(proto, port, ip, hns)
    except Exception as e:  # noqa: BLE001
        print(f"[scan_summary] Nessus hosts-by-port ingest failed: {e}")

    if not port_map:
        return

    ws = wb.create_sheet("Hosts by Port")

    def _ipkey(x):
        parts = x.split(".")
        if len(parts) == 4 and all(o.isdigit() for o in parts):
            return [int(o) for o in parts]
        return [0, 0, 0, 0]

    def _fmt(ipmap):
        fqdnset_to_ips: dict[tuple, list] = {}
        bare_ips = []
        for ip, fqdns in ipmap.items():
            fqdns = [f for f in (fqdns or []) if str(f).strip()]
            if fqdns:
                fqdnset_to_ips.setdefault(tuple(sorted(fqdns)), []).append(ip)
            else:
                bare_ips.append(ip)
        chunks = []
        for fset in sorted(fqdnset_to_ips.keys(), key=lambda t: t[0].lower()):
            ips = sorted(fqdnset_to_ips[fset], key=_ipkey)
            chunks.append(f"{', '.join(fset)} [{', '.join(ips)}]")
        for ip in sorted(bare_ips, key=_ipkey):
            chunks.append(ip)
        return ", ".join(chunks)

    tcp = sorted([k for k in port_map if k[0] == "tcp"], key=lambda k: k[1])
    udp = sorted([k for k in port_map if k[0] == "udp"], key=lambda k: k[1])
    r = 1
    for (proto, port) in tcp + udp:
        ws.cell(row=r, column=1, value=f"Port {port}/{proto}")
        ws.cell(row=r + 1, column=1, value=_fmt(port_map[(proto, port)]))
        r += 4
    ws.column_dimensions["A"].width = 160

def add_targets_grid_sheet(wb, outdir):
    """Analyst working grid: one row per host+port."""
    from pathlib import Path
    from collections import defaultdict
    outdir = Path(outdir)
    rows = imbibe_hosts(outdir) if (outdir / "results.json").exists() else []
    nmap_ports = {(r.get("ip", ""), int(r.get("port", 0) or 0)) for r in (rows or [])}
    uncertain_ports = set()
    nessus_cert_by: dict = {}
    nessus_all_by: dict = {}
    nessus_hsts_by: dict = {}
    try:
        from . import nessus_import, aspect as runmode
        nfiles = list(runmode.answer("nessus_files", []) or []) or \
            [str(p) for p in outdir.rglob("*.nessus")]
        if nfiles:
            rich = (nessus_import.imbibe_multi(nfiles) if len(nfiles) > 1
                    else nessus_import.load(nfiles[0]))
            nessus_cert_by = _nessus_cert_by_hostport(rich)
            nessus_all_by = _nessus_all_by_hostport(rich)
            nessus_hsts_by = _nessus_hsts_by_hostport(rich)
            for ip, h in rich.items():
                if not (h.get("ports") or {}):
                    continue
                hns = ", ".join(h.get("hostnames", []) or [])
                for (proto, port), pd in h.get("ports", {}).items():
                    svc = str(pd.get("service", "")).strip()
                    if svc.endswith("?"):
                        uncertain_ports.add((ip, int(port)))
                    rows.append({"ip": ip, "port": int(port), "service": svc,
                                 "banner": "", "resolved_url": "", "os": "",
                                 "cpe": "", "tunnel": proto, "hostname": "",
                                 "hostnames": hns, "iis": False, "_nessus": True})
    except Exception as e:  # noqa: BLE001
        print(f"[scan_summary] targets-grid Nessus ingest failed: {e}")
    if not rows:
        return
    by_host = defaultdict(dict)
    host_names = {}
    for r in rows:
        ip = r["ip"]
        by_host[ip].setdefault(r["port"], r)
        nm = r.get("hostnames") or r.get("hostname") or ""
        if nm and not host_names.get(ip):
            host_names[ip] = nm
    cert_by = _testssl_issues_by_hostport(outdir)
    dirs_by, files_by = _ffuf_ferox_by_hostport(outdir)
    nuclei_by = _nuclei_by_hostport(outdir)
    ssh_by = _sshaudit_by_hostport(outdir)
    headers_by = _security_headers_by_hostport(outdir)
    retire_by_host = _retirejs_by_host(outdir)
    sns_by = sns_flags(outdir)

    fqdn_by_ip = defaultdict(set)
    _rt = Path(outdir) / "results.tsv"
    if _rt.is_file():
        try:
            for _ln in _rt.read_text(errors="replace").splitlines():
                _cols = [c.strip() for c in _ln.split("\t") if c.strip()]
                if len(_cols) < 2:
                    continue
                _ip = _cols[0]
                for _name in _cols[1:]:
                    _n = _name.split("=", 1)[1] if _name.startswith(("ptr=", "sub=")) else _name
                    if _n and _n != "NO_PTR" and "." in _n:
                        fqdn_by_ip[_ip].add(_n)
        except Exception as e:  # noqa: BLE001
            print(f"[scan_summary] results.tsv FQDN parse failed: {e}")
    if not fqdn_by_ip:
        try:
            _pj = Path(outdir) / "fqdn_pairs.json"
            if _pj.is_file():
                _d = json.loads(_pj.read_text())
                for _k in ("confirmed_1to1", "confirmed_multi"):
                    for _p in (_d.get(_k, []) or []):
                        _ip = str(_p.get("ip", "")).strip()
                        _fq = str(_p.get("fqdn", "")).strip()
                        if _ip and _fq:
                            fqdn_by_ip[_ip].add(_fq)
        except Exception as e:  # noqa: BLE001
            print(f"[scan_summary] fqdn_pairs.json parse failed: {e}")

    honeypot_ips = set()
    try:
        _hp = Path(outdir) / "honeypots.txt"
        if _hp.is_file():
            honeypot_ips = {ln.split()[0].strip() for ln in
                            _hp.read_text(errors="replace").splitlines() if ln.strip()}
    except Exception as e:  # noqa: BLE001
        print(f"[scan_summary] honeypots.txt parse failed: {e}")

    shodan_ports = set()
    shodan_info = {}
    try:
        import csv as _csv2
        _sp = Path(outdir) / "shodan_enrichment.csv"
        if _sp.is_file():
            with open(_sp, newline="", errors="replace") as _fh:
                _rd = _csv2.reader(_fh)
                _hdr = next(_rd, None) or []
                _hl = [h.lower().strip() for h in _hdr]

                def _sx(*names):
                    for n in names:
                        if n in _hl:
                            return _hl.index(n)
                    return -1

                _ii = _sx("ip")
                _ii = _ii if _ii >= 0 else 0
                _pi = _sx("ports")
                _pi = _pi if _pi >= 0 else 1
                _ti, _oi = _sx("tags"), _sx("org")
                _vi = _sx("vulns (cve)", "vulns", "cves")
                for _rr in _rd:
                    if len(_rr) <= max(_ii, _pi):
                        continue
                    _ipv = _rr[_ii].strip()
                    for _pv in str(_rr[_pi]).split(","):
                        _pv = _pv.strip()
                        if _pv.isdigit():
                            shodan_ports.add((_ipv, int(_pv)))

                    def _sc(j):
                        return _rr[j].strip() if 0 <= j < len(_rr) else ""
                    _bits = []
                    if _sc(_pi):
                        _bits.append("ports " + _sc(_pi))
                    if _sc(_vi):
                        _bits.append("CVE " + _sc(_vi))
                    if _sc(_ti):
                        _bits.append("tags " + _sc(_ti))
                    if _sc(_oi):
                        _bits.append("org " + _sc(_oi))
                    if _bits and _ipv:
                        shodan_info[_ipv] = "\n".join(_bits)
    except Exception as e:  # noqa: BLE001
        print(f"[scan_summary] shodan_enrichment.csv parse failed: {e}")

    def _svc_cell(ip, port, base):
        """Service cell with falsepositive and honeypot tags."""
        key = (ip, int(port))
        out = base
        if key in uncertain_ports and key not in nmap_ports and key not in shodan_ports:
            out += ", falsepositive"
        if ip in honeypot_ips:
            out += " [likely-filtered/honeypot]"
        return out

    def _multi(d, ip, port):
        """Merge a by-hostport dict across the IP key and FQDN alias keys."""
        out = []
        for k in [f"{ip}:{port}"] + [f"{fq}:{port}" for fq in fqdn_by_ip.get(ip, ())]:
            out.extend(d.get(k, []) or [])
        return out

    def _domains_for(ip):
        """Domain cell: nmap hostnames and confirmed FQDN aliases."""
        seen, out = set(), []
        for part in (host_names.get(ip, "").split(",") if host_names.get(ip) else []):
            part = part.strip()
            if part and part.lower() not in seen:
                seen.add(part.lower()); out.append(part)
        for fq in sorted(fqdn_by_ip.get(ip, ())):
            if fq.lower() not in seen:
                seen.add(fq.lower()); out.append(fq)
        return "\n".join(out)

    headers = ["Domain Name(s)", "IP Addresses", "Port", "Service", "Protocol",
               "Certificate", "shodan.io", "Banners", "URLs", "CVEs", "Vulnerable Headers",
               "Tech Stack", "Nuclei", "Directories (ffuf && ferox)",
               "DirSearch-Files (ffuf && ferox)", "Certificate Vulnerabilities",
               "JS Code", "Nessus", "SSH Audit", "Exposure Score",
               "OS", "IIS", "IIS SNS", "Nuclei Sev"]
    ws = wb.create_sheet("External Attack Surface")
    for c, name in enumerate(headers, 1):
        cell = ws.cell(row=1, column=c, value=name)
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL
        cell.alignment = Alignment(horizontal="left", vertical="center", wrap_text=True)

    def _stack(vals):
        seen, out = set(), []
        for v in vals or []:
            v = str(v).strip()
            if v and v not in seen:
                seen.add(v); out.append(v)
        return "\n".join(out)

    def _ipkey(x):
        parts = x.split(".")
        return [int(o) for o in parts] if len(parts) == 4 and all(o.isdigit() for o in parts) else [0, 0, 0, 0]

    # Exposure Score, folded in from the former Attack Surface sheet:
    # open ports * 2 + severity-weighted Nuclei findings on the host.
    _sev_weight = {"CRITICAL": 10, "HIGH": 6, "MEDIUM": 3, "LOW": 1, "INFO": 0}

    def _exposure(ip):
        nscore = 0
        for hpk, finds in nuclei_by.items():
            if hpk.startswith(ip + ":"):
                for f in finds:
                    sev = f.split("]")[0].strip("[") if "]" in f else ""
                    nscore += _sev_weight.get(sev.upper(), 0)
        return len(by_host.get(ip, {})) * 2 + nscore

    import re as _re_cve
    _CVE_RE = _re_cve.compile(r"CVE-\d{4}-\d{3,7}", _re_cve.I)

    def _cves_cell(ip, port):
        text = " ".join(_multi(nuclei_by, ip, port) + _multi(nessus_all_by, ip, port))
        return "\n".join(sorted(set(m.group(0).upper()
                                    for m in _CVE_RE.finditer(text))))

    def _js_for(ip):
        cands = {ip}
        for part in str(host_names.get(ip, "")).split(","):
            if part.strip():
                cands.add(part.strip().lower())
        for fq in fqdn_by_ip.get(ip, ()):
            cands.add(str(fq).strip().lower())
        seen, acc = set(), []
        for c in cands:
            for lbl in retire_by_host.get(c, []):
                if lbl not in seen:
                    seen.add(lbl)
                    acc.append(lbl)
        return "\n".join(acc)

    def _nuclei_sev(ip, port):
        from collections import Counter as _C
        c = _C()
        for f in _multi(nuclei_by, ip, port):
            sev = f.split("]")[0].strip("[").upper() if "]" in f else ""
            if sev:
                c[sev] += 1
        return " ".join(f"{s[0]}{c[s]}" for s in
                        ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO") if c.get(s))

    _exp_cache = {ip: _exposure(ip) for ip in by_host}
    r_i = 2
    for ip in sorted(by_host.keys(), key=lambda x: (-_exp_cache.get(x, 0), _ipkey(x))):
        first = True
        for port in sorted(by_host[ip].keys()):
            row = by_host[ip][port]
            hp = f"{ip}:{port}"
            proto = row.get("tunnel") or "tcp"
            vals = {1: _domains_for(ip) if first else "", 2: ip if first else "",
                    3: f"{port}",
                    4: _svc_cell(ip, port, row.get("service", "")),
                    5: proto,
                    6: _stack(_multi(nessus_cert_by, ip, port)),
                    7: (shodan_info.get(ip, "") if first else ""),
                    8: row.get("banner", ""),
                    9: row.get("resolved_url", ""), 10: _cves_cell(ip, port),
                    11: _stack(_multi(nessus_hsts_by, ip, port) + _multi(headers_by, ip, port)),
                    12: row.get("cpe", ""), 13: _stack(_multi(nuclei_by, ip, port)),
                    14: _stack(_multi(dirs_by, ip, port)), 15: _stack(_multi(files_by, ip, port)),
                    16: _stack(_multi(cert_by, ip, port)),
                    17: (_js_for(ip) if first else ""),
                    18: _stack(_multi(nessus_all_by, ip, port)) or ("yes" if row.get("_nessus") else ""),
                    19: _stack(_multi(ssh_by, ip, port)),
                    20: (_exp_cache.get(ip, 0) if first else ""),
                    21: row.get("os", ""),
                    22: "Y" if row.get("iis") else "",
                    23: "Y" if sns_by.get((ip, port)) else "",
                    24: _nuclei_sev(ip, port)}
            for c, v in vals.items():
                cell = ws.cell(row=r_i, column=c, value=_scrub(v))
                cell.font = BODY_FONT
                cell.alignment = Alignment(vertical="top", wrap_text=True)
            r_i += 1
            first = False
    widths = {1: 28, 2: 16, 3: 8, 4: 12, 5: 9, 6: 30, 7: 16, 8: 30, 9: 30,
              10: 20, 11: 8, 12: 24, 13: 30, 14: 34, 15: 34, 16: 30, 17: 20, 18: 10,
              19: 30, 20: 14, 21: 18, 22: 6, 23: 8, 24: 14}
    for c, w in widths.items():
        ws.column_dimensions[ws.cell(row=1, column=c).column_letter].width = w
    ws.freeze_panes = "A2"

_HSTS_IDS = {"142960"}
_CERT_TLS_IDS = {"104743", "157288", "57582", "51192", "69551"}
_NESSUS_FIND_RE = None

def _nessus_all_by_hostport(rich: dict) -> dict:
    """Every Nessus finding per ip:port as 'Plugin Name [pluginID]'."""
    import re
    pat = re.compile(r"^\[[A-Z]+ (\d+)\]\s+-[^-]*-\s+(\d+)\s+(.*)$")
    out: dict = {}
    for _ip, host in (rich or {}).items():
        for (proto, port), pd in (host.get("ports", {}) or {}).items():
            for f in (pd.get("findings", []) or []):
                m = pat.match(str(f).strip())
                if m:
                    fport, pid, pname = m.group(1), m.group(2), m.group(3).strip()
                    label = f"{pname} [{pid}]"
                    key = f"{_ip}:{fport}"
                else:
                    label = str(f).strip()
                    key = f"{_ip}:{port}"
                bucket = out.setdefault(key, [])
                if label and label not in bucket:
                    bucket.append(label)
    return out

def _nessus_hsts_by_hostport(rich: dict) -> dict:
    """HSTS-missing per ip:port."""
    import re
    pat = re.compile(r"^\[[A-Z]+ (\d+)\]\s+-[^-]*-\s+(\d+)\s+(.*)$")
    out: dict = {}
    for _ip, host in (rich or {}).items():
        for (proto, port), pd in (host.get("ports", {}) or {}).items():
            for f in (pd.get("findings", []) or []):
                m = pat.match(str(f).strip())
                if not m:
                    continue
                fport, pid, pname = m.group(1), m.group(2), m.group(3).strip()
                if pid in _HSTS_IDS or "hsts" in pname.lower():
                    key = f"{_ip}:{fport}"
                    if "Missing" not in out.setdefault(key, []):
                        out[key].append("Missing")
    return out

def _nessus_cert_by_hostport(rich: dict) -> dict:
    """Cert/TLS findings per ip:port for the Targets grid Certificate column."""
    import re
    _KW = ("certificate", "self-signed", "self signed", "ssl", "tls",
           "sweet32", "cipher", "poodle", "beast", "drown", "logjam",
           "freak", "rc4", "robot")
    _pat = re.compile(r"^\[[A-Z]+ (\d+)\]\s+-[^-]*-\s+(\d+)\s+(.*)$")
    out: dict = {}
    for _ip, host in (rich or {}).items():
        for (proto, port), pd in (host.get("ports", {}) or {}).items():
            for f in (pd.get("findings", []) or []):
                m = _pat.match(str(f).strip())
                if m:
                    fport, pid, pname = m.group(1), m.group(2), m.group(3).strip()
                else:
                    fport, pid, pname = str(port), "", str(f).strip()
                low = pname.lower()
                if pid not in _CERT_TLS_IDS and not any(k in low for k in _KW):
                    continue
                label = f"{pname} [{pid}]" if pid else pname
                key = f"{_ip}:{fport}"
                bucket = out.setdefault(key, [])
                if label not in bucket:
                    bucket.append(label)
    return out

def _testssl_issues_by_hostport(outdir):
    out = {}
    for _endpoint, host, port_s, findings in iter_testssl_endpoints(outdir):
        if not port_s:
            continue
        hp = f"{host}:{port_s}"
        for item in findings:
            fid = str(item.get("id", "")).lower()
            sev = str(item.get("severity", "")).upper()
            fin = str(item.get("finding", ""))
            flag = None
            if "trust" in fid or "chain" in fid:
                flag = f"trust/chain: {fin}"
            elif "expire" in fid or "expiration" in fid:
                flag = f"expiry: {fin}"
            elif "selfsigned" in fid or "self signed" in fin.lower():
                flag = "self-signed certificate"
            elif ("algorithm" in fid or "sig" in fid) and (sev in ("HIGH", "CRITICAL") or "weak" in fin.lower()):
                flag = f"weak signing: {fin}"
            elif sev in ("HIGH", "CRITICAL") and "cert" in fid:
                flag = f"{fid}: {fin}"
            if flag:
                out.setdefault(hp, []).append(flag)
    return out

def _ffuf_ferox_rows(outdir):
    """B1: status-aware parse of ffuf/feroxbuster output. Returns a list of
    {host, port, url, status, tool} for EVERY hit. Parses structured fields
    (ffuf results[].url/.status; feroxbuster JSON-lines url/status) instead of
    regex-grepping URLs, so it carries the status code AND never picks up the
    ffuf commandline / FUZZ-template URL. Feeds both the 200-only Targets columns
    and the raw audit tabs."""
    from pathlib import Path
    from urllib.parse import urlsplit
    rows = []

    def _hp(url):
        try:
            parts = urlsplit(url)
        except ValueError:
            return None, None
        host = parts.hostname or ""
        try:
            port = parts.port
        except ValueError:
            port = None
        if not port:
            port = 443 if parts.scheme == "https" else 80
        return host, port

    for p in Path(outdir).glob("ffuf_*.json"):
        try:
            data = json.loads(p.read_text(errors="replace"))
        except (ValueError, OSError):
            continue
        for r in (data.get("results", []) if isinstance(data, dict) else []):
            url = str(r.get("url", "")).strip()
            if not url:
                continue
            host, port = _hp(url)
            if not host:
                continue
            try:
                status = int(r.get("status", 0) or 0)
            except (TypeError, ValueError):
                status = 0
            rows.append({"host": host, "port": port, "url": url,
                         "status": status, "tool": "ffuf"})

    for p in Path(outdir).glob("feroxbuster_*.json"):
        try:
            text = p.read_text(errors="replace")
        except OSError:
            continue
        for ln in text.splitlines():
            ln = ln.strip()
            if not ln or '"response"' not in ln:
                continue
            try:
                o = json.loads(ln)
            except ValueError:
                continue
            if o.get("type") != "response":
                continue
            url = str(o.get("url", "")).strip()
            if not url:
                continue
            host, port = _hp(url)
            if not host:
                continue
            try:
                status = int(o.get("status", 0) or 0)
            except (TypeError, ValueError):
                status = 0
            rows.append({"host": host, "port": port, "url": url,
                         "status": status, "tool": "feroxbuster"})
    return rows

def _ffuf_ferox_by_hostport(outdir):
    """B2: Targets-grid Directories/Files, keyed host:port, 200-ONLY. Directory
    vs file split by whether the last path segment has an extension. Only 200s
    reach the Targets page; the raw tabs carry the full captured set."""
    from urllib.parse import urlsplit
    dirs, files = {}, {}
    for r in _ffuf_ferox_rows(outdir):
        if r["status"] != 200:
            continue
        hp = f'{r["host"]}:{r["port"]}'
        path = urlsplit(r["url"]).path or "/"
        bucket = files if ("." in path.rsplit("/", 1)[-1]) else dirs
        b = bucket.setdefault(hp, [])
        if r["url"] not in b:
            b.append(r["url"])
    return dirs, files

def _add_hits_sheet(wb, outdir, title, tool=None, status_only=None):
    """B3: raw/concise ffuf|feroxbuster hits tab. Single tab with a Host column,
    sorted by status (200 first, up to 500) so the useful groups scroll to the
    top. tool=None -> both tools; status_only=200 -> concise 200-only view.
    Returns True if the sheet was added."""
    rows = _ffuf_ferox_rows(outdir)
    if tool:
        rows = [r for r in rows if r["tool"] == tool]
    if status_only is not None:
        rows = [r for r in rows if r["status"] == status_only]
    if not rows:
        return False
    _seen, _uniq = set(), []
    for r in rows:
        k = (r["tool"], r["host"], r["port"], r["status"], r["url"])
        if k not in _seen:
            _seen.add(k)
            _uniq.append(r)
    rows = _uniq
    rows.sort(key=lambda r: (r["status"] if r["status"] else 9999, r["host"], r["url"]))
    ws = wb.create_sheet(title[:31])
    for c, h in enumerate(["Host", "Port", "Status", "URL", "Tool"], 1):
        cell = ws.cell(row=1, column=c, value=h)
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL
    for i, r in enumerate(rows, 2):
        ws.cell(row=i, column=1, value=r["host"])
        ws.cell(row=i, column=2, value=r["port"])
        ws.cell(row=i, column=3, value=r["status"])
        ws.cell(row=i, column=4, value=r["url"])
        ws.cell(row=i, column=5, value=r["tool"])
    for c, w in {1: 30, 2: 8, 3: 8, 4: 80, 5: 12}.items():
        ws.column_dimensions[chr(64 + c)].width = w
    return True

def add_ffuf_raw_sheet(wb, outdir):
    """ffuf raw audit tab: every ffuf hit (all captured codes), status-sorted."""
    return _add_hits_sheet(wb, outdir, "ffuf (raw)", tool="ffuf")

def add_feroxbuster_raw_sheet(wb, outdir):
    """feroxbuster raw audit tab: every ferox hit (all captured codes), status-sorted."""
    return _add_hits_sheet(wb, outdir, "feroxbuster (raw)", tool="feroxbuster")

def add_feroxbuster_concise_sheet(wb, outdir):
    """feroxbuster concise tab: 200 responses only (the 'confirmed live' view)."""
    return _add_hits_sheet(wb, outdir, "feroxbuster (200s)", tool="feroxbuster", status_only=200)

def _nessus_rich_from_disk(outdir):
    """Reconstruct the Nessus 'rich' parse from disk at report time. {} if none."""
    from pathlib import Path
    try:
        from . import nessus_import, aspect as runmode
        nfiles = list(runmode.answer("nessus_files", []) or []) or \
            [str(p) for p in Path(outdir).rglob("*.nessus")]
        if not nfiles:
            return {}
        return (nessus_import.imbibe_multi(nfiles) if len(nfiles) > 1
                else nessus_import.load(nfiles[0]))
    except Exception:  # noqa: BLE001
        return {}

def add_severity_matrix_sheet_from_disk(wb, outdir):
    rich = _nessus_rich_from_disk(outdir)
    if not rich:
        return False
    return add_severity_matrix_sheet(wb, rich)

def add_nessus_vs_nmap_sheet_from_disk(wb, outdir):
    from pathlib import Path
    rich = _nessus_rich_from_disk(outdir)
    if not rich:
        return False
    nmap_results = {}
    rj = Path(outdir) / "results.json"
    if rj.exists():
        try:
            nmap_results = json.loads(rj.read_text())
        except Exception:  # noqa: BLE001
            nmap_results = {}
    return add_nessus_vs_nmap_sheet(wb, nmap_results, rich, nessus_used=True)

_VERIFY_CMDS = [
    ("aws", "aws sts get-caller-identity   (configure the key/secret first)"),
    ("github", 'curl -sS -H "Authorization: token <SECRET>" https://api.github.com/user'),
    ("gitlab", 'curl -sS -H "PRIVATE-TOKEN: <SECRET>" https://gitlab.com/api/v4/user'),
    ("slack", "curl -sS -d token=<SECRET> https://slack.com/api/auth.test"),
    ("stripe", "curl -sS https://api.stripe.com/v1/account -u <SECRET>:"),
    ("sendgrid", 'curl -sS -H "Authorization: Bearer <SECRET>" https://api.sendgrid.com/v3/scopes'),
    ("npm", 'curl -sS -H "Authorization: Bearer <SECRET>" https://registry.npmjs.org/-/whoami'),
    ("gcp", "gcloud auth activate-service-account --key-file=<saved-json>; gcloud auth list"),
]


def _verify_hint(detector: str) -> str:
    d = (detector or "").lower()
    for key, cmd in _VERIFY_CMDS:
        if key in d:
            return cmd
    return ("verify this %s credential manually against its provider's API (one "
            "authenticated read) only to confirm validity for the client; never "
            "use it further" % (detector or "unknown"))


def fix_secrets_sidecar(outdir):
    """Write github_secrets_<org>.txt sidecar files; returns the first path, or None."""
    import json
    import os
    from pathlib import Path as _P
    outdir = _P(outdir)
    by_org: dict[str, list[str]] = {}
    for p in sorted(outdir.glob("trufflehog_*.jsonl")):
        org = p.stem[len("trufflehog_"):] or "org"
        try:
            text = p.read_text(errors="replace")
        except OSError:
            continue
        for ln in text.splitlines():
            ln = ln.strip()
            if not ln.startswith("{"):
                continue
            try:
                o = json.loads(ln)
            except ValueError:
                continue
            det = o.get("DetectorName") or o.get("detector_name") or ""
            if not det:
                continue
            raw = str(o.get("Raw") or o.get("RawV2") or "")
            meta = (o.get("SourceMetadata") or {}).get("Data") or {}
            src_bits, link = [], ""
            for k in ("Github", "Git", "Gitlab", "Filesystem"):
                d = meta.get(k) or {}
                if d:
                    for f in ("repository", "file", "line", "commit", "email"):
                        if d.get(f):
                            src_bits.append(f"{f}={d.get(f)}")
                    link = d.get("link") or d.get("repository") or ""
                    break
            conf = "VERIFIED" if o.get("Verified") else "unverified / candidate"
            by_org.setdefault(org, []).append("\n".join([
                "-" * 64,
                f"detector  : {det}",
                f"confidence: {conf}",
                f"source    : {'; '.join(src_bits) or '(unknown)'}",
                f"link      : {link or '(none)'}",
                f"secret    : {raw or '(not captured in output)'}",
                f"verify    : {_verify_hint(det)}  (substitute <SECRET> with the above)",
            ]))
    header = [
        "# LOCAL, RESTRICTED - DO NOT SHARE. Live candidate secrets in cleartext,",
        "# for MANUAL verification only. This file is NOT embedded in the workbook;",
        "# a convenient 0600 copy with verify hints. Verification is a",
        "# single authenticated read to confirm the credential works for the",
        "# client - never use a found secret for anything else. Delete after the",
        "# engagement.",
        "",
    ]
    first = None
    for org, blocks in by_org.items():
        if not blocks:
            continue
        path = outdir / f"github_secrets_{org}.txt"
        path.write_text("\n".join(header + blocks) + "\n", encoding="utf-8")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        first = first or path
    return first


def add_secrets_sheet(wb, outdir):
    """Parse trufflehog secrets into a Secrets tab (raw value; operator artifact)."""
    from pathlib import Path
    rows = []
    for p in Path(outdir).glob("trufflehog_*.jsonl"):
        try:
            text = p.read_text(errors="replace")
        except OSError:
            continue
        for ln in text.splitlines():
            ln = ln.strip()
            if not ln.startswith("{"):
                continue
            try:
                o = json.loads(ln)
            except ValueError:
                continue
            det = o.get("DetectorName") or o.get("detector_name") or ""
            if not det:
                continue
            ver = "yes" if o.get("Verified") else ""
            red = str(o.get("Raw") or o.get("RawV2") or o.get("Redacted") or "")
            src = ""
            meta = (o.get("SourceMetadata") or {}).get("Data") or {}
            for k in ("Git", "Github", "Filesystem", "Gitlab"):
                d = meta.get(k) or {}
                if d:
                    src = d.get("repository") or d.get("file") or d.get("link") or str(d)
                    break
            rows.append((str(det), ver, str(src)[:120], str(red)[:200]))
    if not rows:
        return False
    rows.sort(key=lambda r: (r[1] != "yes", r[0]))
    ws = wb.create_sheet("Secrets")
    for c, h in enumerate(["Detector", "Verified", "Source", "Secret"], 1):
        cell = ws.cell(row=1, column=c, value=h)
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL
    for i, r in enumerate(rows, 2):
        for c, v in enumerate(r, 1):
            ws.cell(row=i, column=c, value=_scrub(v))
    for c, w in {1: 20, 2: 10, 3: 50, 4: 60}.items():
        ws.column_dimensions[chr(64 + c)].width = w
    return True

def add_linkthief_emails_sheet(wb, outdir, spray_domains=None):
    """Parse LinkThief guessed emails into a tab, filtered to the spray domain(s)."""
    from pathlib import Path
    import csv as _csv
    doms = [d.strip().lstrip("@").lower()
            for d in (spray_domains or []) if d and d.strip()]
    suffixes = tuple("@" + d for d in doms)
    rows = []
    for p in Path(outdir).glob("linkthief_*.csv"):
        try:
            with open(p, newline="") as fh:
                for r in _csv.DictReader(fh):
                    em = (r.get("attempted_email") or "").strip().lower()
                    if "@" not in em:
                        continue
                    if suffixes and not em.endswith(suffixes):
                        continue
                    cat = (r.get("category") or "").strip()
                    name = " ".join(x for x in [(r.get("parsed_first") or "").strip(),
                                                (r.get("parsed_last") or "").strip()] if x)
                    rows.append((em, cat, name))
        except OSError:
            continue
    if not rows:
        return False
    seen, uniq = set(), []
    for r in rows:
        if r[0] not in seen:
            seen.add(r[0]); uniq.append(r)
    uniq.sort(key=lambda r: r[0])
    ws = wb.create_sheet("LinkThief Emails")
    for c, h in enumerate(["Email (guessed)", "Category", "Name"], 1):
        cell = ws.cell(row=1, column=c, value=h)
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL
    for i, r in enumerate(uniq, 2):
        for c, v in enumerate(r, 1):
            ws.cell(row=i, column=c, value=v)
    for c, w in {1: 40, 2: 16, 3: 30}.items():
        ws.column_dimensions[chr(64 + c)].width = w
    return True

def add_cloud_assets_sheet(wb, outdir):
    """Build a Cloud Assets tab from cloud_enum findings."""
    try:
        from . import cloud_enum
        findings = cloud_enum.solve_findings(outdir)
    except Exception:  # noqa: BLE001
        return False
    if not findings:
        return False
    ws = wb.create_sheet("Cloud Assets")
    for c, h in enumerate(["Provider", "Status", "URL / Detail"], 1):
        cell = ws.cell(row=1, column=c, value=h)
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL
    for i, row in enumerate(findings, 2):
        for c, v in enumerate(list(row)[:3], 1):
            ws.cell(row=i, column=c, value=v)
    for c, w in {1: 14, 2: 12, 3: 90}.items():
        ws.column_dimensions[chr(64 + c)].width = w
    return True

def add_live_urls_sheet_from_disk(wb, outdir):
    from pathlib import Path
    urls = []
    for p in Path(outdir).glob("*_live_urls.txt"):
        try:
            urls.extend(u.strip() for u in p.read_text(errors="replace").splitlines()
                        if u.strip())
        except OSError:
            continue
    urls = list(dict.fromkeys(urls))
    if not urls:
        return False
    return add_live_urls_sheet(wb, urls)

def _nuclei_by_hostport(outdir):
    from pathlib import Path
    from urllib.parse import urlsplit
    out = {}
    for p in list(Path(outdir).glob("nuclei*.jsonl")) + list(Path(outdir).glob("nuclei*.json")):
        try:
            for line in p.read_text(errors="replace").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    o = json.loads(line)
                except ValueError:
                    continue
                url = o.get("matched-at") or o.get("host") or ""
                info = o.get("info", {}) or {}
                name = info.get("name", "") or o.get("template-id", "")
                sev = (info.get("severity", "") or "").upper()
                try:
                    parts = urlsplit(url if "://" in url else f"http://{url}")
                    host = parts.hostname or url
                    port = parts.port or (443 if parts.scheme == "https" else 80)
                except ValueError:
                    continue
                hp = f"{host}:{port}"
                out.setdefault(hp, []).append(f"[{sev}] {name}")
        except OSError:
            continue
    return out

def add_manual_retest_sheet(wb, outdir):
    """Manual Re-Test tab listing targets/commands that did not complete cleanly."""
    from pathlib import Path
    outdir = Path(outdir)
    sections = {}

    def _add(tool, reason, lines):
        if not lines:
            return
        sections.setdefault(tool, [])
        sections[tool].append((reason, [l for l in lines if l.strip()]))

    fmap = {
        "ffuf_skipped_dead.txt": ("ffuf", "skipped, no response (dead/rate-limited)"),
        "ffuf_rate_limited.txt": ("ffuf", "cancelled, strong rate limiting"),
        "feroxbuster_skipped.txt": ("feroxbuster", "skipped"),
        "feroxbuster_rate_limited.txt": ("feroxbuster", "cancelled, rate limiting"),
    }
    for fname, (tool, reason) in fmap.items():
        p = outdir / fname
        if p.is_file():
            try:
                _add(tool, reason, p.read_text(errors="replace").splitlines())
            except OSError:
                pass

    for p in sorted(outdir.glob("*_errors.txt")):
        tool = p.stem.replace("_errors", "")
        try:
            _add(tool, "errors (did-not-complete / completed-with-error)",
                 p.read_text(errors="replace").splitlines())
        except OSError:
            pass

    if not sections:
        return

    ws = wb.create_sheet("Manual Re-Test")
    title = ws.cell(row=1, column=1,
                    value="Manual Re-Test (Failed/Errored/Cancelled commands), "
                          "re-run these by hand")
    title.font = HEADER_FONT
    title.fill = HEADER_FILL
    r = 3
    for tool in sorted(sections.keys()):
        tcell = ws.cell(row=r, column=1, value=f"=== {tool} ===")
        tcell.font = HEADER_FONT
        r += 1
        for reason, lines in sections[tool]:
            ws.cell(row=r, column=1, value=f"  [{reason}]").font = BODY_FONT
            r += 1
            for ln in lines:
                ws.cell(row=r, column=1, value=f"    {ln}").font = BODY_FONT
                r += 1
            r += 1
        r += 1
    ws.column_dimensions["A"].width = 110

def add_analyst_synthesis_sheets(wb, outdir):
    """Build analyst-facing synthesis tabs cross-referencing the scan."""
    from pathlib import Path
    from collections import defaultdict
    outdir = Path(outdir)

    hosts = imbibe_hosts(outdir) if (outdir / "results.json").exists() else []
    open_ports = defaultdict(set)
    services = defaultdict(set)
    for r in hosts:
        open_ports[r["ip"]].add(r["port"])
        if r.get("service"):
            services[r["ip"]].add(f"{r['port']}/{r['service']}")

    nuclei_by = {}
    try:
        nuclei_by = _nuclei_by_hostport(outdir)
    except Exception as e:  # noqa: BLE001
        print(f"[scan_summary] nuclei-by-hostport collection failed: {e}")
    ws3 = wb.create_sheet("Exposure & Creds")
    ws3.append(["Type", "Value / Host", "Source"])
    for c in range(1, 4):
        ws3.cell(row=1, column=c).font = HEADER_FONT
        ws3.cell(row=1, column=c).fill = HEADER_FILL
    for patt, label in (("*secret*.txt", "Secret"), ("*jsluice_secrets*", "JS Secret"),
                        ("trufflehog*", "Trufflehog"), ("gitleaks*", "Gitleaks"),
                        ("dehashed*", "Breach Cred")):
        for p in outdir.glob(patt):
            try:
                n = 0
                for ln in p.read_text(errors="replace").splitlines():
                    if ln.strip() and n < 200:
                        ws3.append([label, ln.strip()[:120], p.name]); n += 1
            except OSError:
                pass
    if ws3.max_row == 1:
        ws3.append(["(none found)", "", ""])
    for col, w in zip("ABC", (18, 70, 30)):
        ws3.column_dimensions[col].width = w
    ws3.freeze_panes = "A2"

    ws4 = wb.create_sheet("Tech Stack Rollup")
    ws4.append(["Host", "Technology", "Version", "Source"])
    for c in range(1, 5):
        ws4.cell(row=1, column=c).font = HEADER_FONT
        ws4.cell(row=1, column=c).fill = HEADER_FILL
    rows_out = []
    import re as _re
    for r in hosts:
        host = r.get("hostnames") or r.get("ip") or ""
        for cpe in (r.get("cpe") or "").split(","):
            cpe = cpe.strip()
            if not cpe:
                continue
            parts = cpe.replace("cpe:/", "").replace("cpe:2.3:", "").split(":")
            prod = parts[2] if len(parts) > 2 else cpe
            ver = parts[3] if len(parts) > 3 else ""
            rows_out.append((host, prod, ver, "nmap/CPE"))
        ban = r.get("banner") or ""
        m = _re.search(r"([A-Za-z][\w\-]+)[/ ]v?(\d+[\w.\-]*)", ban)
        if m:
            rows_out.append((host, m.group(1), m.group(2), "banner"))
        elif ban:
            rows_out.append((host, ban[:40], "", "banner"))
    hp = outdir / "httpx_output.jsonl"
    if hp.exists():
        try:
            for line in hp.read_text(errors="replace").splitlines():
                try:
                    o = json.loads(line)
                except ValueError:
                    continue
                host = o.get("input") or o.get("host") or o.get("url", "")
                for t in (o.get("tech") or o.get("technologies") or []):
                    tm = _re.match(r"(.+?)[: ]v?(\d[\w.\-]*)$", str(t))
                    if tm:
                        rows_out.append((host, tm.group(1), tm.group(2), "httpx"))
                    else:
                        rows_out.append((host, str(t), "", "httpx"))
        except OSError:
            pass
    seen = set()
    for host, tech, ver, src in sorted(rows_out):
        key = (host, tech.lower(), ver)
        if key in seen:
            continue
        seen.add(key)
        ws4.append([host, tech, ver, src])
    if ws4.max_row == 1:
        ws4.append(["(none parsed)", "", "", ""])
    for col, w in zip("ABCD", (30, 34, 16, 14)):
        ws4.column_dimensions[col].width = w
    ws4.freeze_panes = "A2"

    ws5 = wb.create_sheet("Coverage & Confidence")
    ws5.append(["Metric", "Value"])
    for c in range(1, 3):
        ws5.cell(row=1, column=c).font = HEADER_FONT
        ws5.cell(row=1, column=c).fill = HEADER_FILL

    def _lines(*names):
        n = 0
        for nm in names:
            for p in outdir.glob(nm):
                try:
                    n += sum(1 for l in p.read_text(errors="replace").splitlines() if l.strip())
                except OSError:
                    pass
        return n

    from collections import Counter as _Csev
    _sevc = _Csev()
    for _finds in nuclei_by.values():
        for _f in _finds:
            _s = _f.split("]")[0].strip("[").upper() if "]" in _f else ""
            if _s:
                _sevc[_s] += 1
    _sev_str = " ".join(f"{k[0]}{_sevc[k]}" for k in
                        ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO") if _sevc.get(k)) or "none"

    for _metric, _value in (
        ("Hosts with open ports", len(open_ports)),
        ("Open ports (total)", sum(len(v) for v in open_ports.values())),
        ("Subdomains enumerated", _lines("subdomains_*.subfinder.txt", "subdomains_*.raw.txt")),
        ("Emails harvested", _lines("snov_*.emails.txt")),
        ("Secrets flagged (trufflehog/gitleaks)", _lines("trufflehog_*.jsonl", "gitleaks_*.json")),
        ("testssl endpoints audited", len(list(outdir.glob("testssl_*.json")))),
        ("Web content hits (ffuf/ferox)", _lines("ffuf_hits.txt")),
        ("Nuclei hosts with findings", len(set(hp.split(":")[0] for hp in nuclei_by))),
        ("Nuclei findings by severity", _sev_str),
        ("Targets skipped/rate-limited (ffuf)",
         _lines("ffuf_skipped_dead.txt", "ffuf_rate_limited.txt")),
        ("Tools completed (.done markers)", len(list(outdir.glob("*.done")))),
        ("Tools that logged errors", len(list(outdir.glob("*_errors.txt")))),
        ("Note", "Skipped/errored items are in the Manual Re-Test tab"),
    ):
        ws5.append([_metric, _value])
    for col, w in zip("AB", (42, 54)):
        ws5.column_dimensions[col].width = w

def add_nuclei_by_host_sheet(wb, outdir):
    """nuclei raw results organized by host."""
    from pathlib import Path
    from collections import defaultdict, Counter
    outdir = Path(outdir)
    by_host = defaultdict(list)
    for p in list(outdir.glob("nuclei*.jsonl")) + list(outdir.glob("nuclei*.json")):
        try:
            for line in p.read_text(errors="replace").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    o = json.loads(line)
                except ValueError:
                    continue
                host = o.get("host") or o.get("matched-at") or "(unknown)"
                info = o.get("info", {}) or {}
                name = info.get("name", "") or o.get("template-id", "")
                sev = (info.get("severity", "") or "").upper()
                matched = o.get("matched-at", "")
                by_host[host].append((sev, name, matched))
        except OSError:
            continue
    if not by_host:
        return
    ws = wb.create_sheet("nuclei")
    for c, h in enumerate(["Host", "Severity", "Finding", "Matched At", "Count"], 1):
        cell = ws.cell(row=1, column=c, value=h)
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL
    r = 2
    _sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4, "": 5}
    for host in sorted(by_host):
        # collapse rows that are 100% identical (same severity, finding and
        # matched-at) into one, with Count = how many times nuclei emitted it.
        tally = Counter(by_host[host])
        uniq = sorted(tally.items(), key=lambda kv: _sev_rank.get(kv[0][0], 9))
        for (sev, name, matched), count in uniq:
            ws.cell(row=r, column=1, value=_scrub(host)).font = BODY_FONT
            ws.cell(row=r, column=2, value=_scrub(sev)).font = BODY_FONT
            ws.cell(row=r, column=3, value=_scrub(name)).font = BODY_FONT
            ws.cell(row=r, column=4, value=_scrub(matched)).font = BODY_FONT
            ws.cell(row=r, column=5, value=count).font = BODY_FONT
            r += 1
        r += 2
    for col, w in zip("ABCDE", (34, 12, 50, 50, 8)):
        ws.column_dimensions[col].width = w
    ws.freeze_panes = "A2"

def add_scan_summary_sheet(wb, outdir):
    """Add a 'Scan Summary' sheet to an existing workbook from phase-0 output."""
    outdir = Path(outdir)
    rows = imbibe_hosts(outdir)
    ntally = nuclei_tally(outdir)
    ttally = testssl_tally(outdir)
    snsf = sns_flags(outdir)

    headers = (["IP", "Port", "Service", "Banner", "Resolved URL",
                "OS", "CPE", "TLS", "IIS (nmap)", "Hostnames (subdomains)"]
               + [s.capitalize() for s in NUCLEI_SEVERITIES]
               + [label for _, label in TESTSSL_VULNS]
               + ["IIS ShortName (SNS)"])

    ws = wb.create_sheet("Scan Summary")
    for c, name in enumerate(headers, 1):
        cell = ws.cell(row=1, column=c, value=name)
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL
        cell.alignment = Alignment(horizontal="left", vertical="center")
    ws.freeze_panes = "F2"

    for r in rows:
        key = (r["ip"], r["port"])
        nt = ntally.get(key, {})
        if not nt and r["resolved_url"]:
            _h = urlparse(r["resolved_url"]).hostname or ""
            nt = ntally.get((_h, r["port"]), {})
        tt = ttally.get(key, {})
        if not tt and r["resolved_url"]:
            h = urlparse(r["resolved_url"]).hostname or ""
            tt = ttally.get((h, r["port"]), {})

        row = [r["ip"], r["port"], r["service"], r["banner"], r["resolved_url"],
               r.get("os", ""), r.get("cpe", ""),
               "ssl" if r.get("tunnel") == "ssl" else "", r.get("iis", ""),
               r.get("hostnames", "")]
        row += [nt.get(s, 0) or "" for s in NUCLEI_SEVERITIES]
        row += [tt.get(label, 0) or "" for _, label in TESTSSL_VULNS]
        sns_v = snsf.get(key)
        if sns_v is None and r["resolved_url"]:
            h = urlparse(r["resolved_url"]).hostname or ""
            sns_v = snsf.get((h, r["port"]))
        row += ["Y" if sns_v else ""]
        ws.append([_scrub(v) for v in row])

    for rrow in ws.iter_rows(min_row=2):
        for cell in rrow:
            cell.font = BODY_FONT

    widths = ([16, 7, 14, 34, 40, 18, 34, 6, 11, 30] + [9] * len(NUCLEI_SEVERITIES)
              + [11] * len(TESTSSL_VULNS) + [18])
    for c, w in enumerate(widths, 1):
        ws.column_dimensions[ws.cell(row=1, column=c).column_letter].width = w
    return ws

SECTION_FILL = PatternFill("solid", start_color="374151")
SECTION_FONT = Font(name=FONT, size=FONT_SIZE, bold=True, color="FFFFFF")
COUNT_LABEL_FONT = Font(name=FONT, size=FONT_SIZE, bold=True)

def add_at_a_glance_sheet(wb, summaries, outdir=None, spray_domains=None):
    """Add the 'At a Glance' dashboard tab."""
    if summaries is None:
        summaries = []
    if not isinstance(summaries, (list, tuple)):
        summaries = [summaries]

    emails = set()
    files = {}
    secrets_high = []
    secrets_other = 0
    ep_first, ep_third = set(), set()
    jsf_first, jsf_third = set(), set()
    documents = cdn_documents = skipped = 0
    external_documents = 0
    external_doc_list = []
    jsluice_flag = False
    retire_findings, retire_high = [], 0
    domains = []
    secrets_by_host = []
    emails_by_host = []

    for s in summaries:
        if s is None:
            continue
        _host = getattr(s, "domain", "") or "?"
        domains.append(_host)
        emails |= s.emails
        for _e in sorted(s.emails):
            emails_by_host.append((_host, _e))
        files.update(s.files)
        secrets_high.extend(s.secrets_high)
        for _sec in s.secrets_high:
            try:
                _t, _v, _w = _sec
            except Exception:  # noqa: BLE001
                _t, _v, _w = ("", str(_sec), "")
            secrets_by_host.append((_host, _t, _v, _w))
        secrets_other += s.secrets_other_count
        ep_first |= s.js_endpoints_first
        ep_third |= s.js_endpoints_third
        jsf_first |= s.js_files_first
        jsf_third |= s.js_files_third
        documents += s.documents
        cdn_documents += s.cdn_documents
        external_documents += getattr(s, "external_documents", 0)
        external_doc_list.extend(getattr(s, "external_doc_list", []) or [])
        skipped += s.skipped_links
        jsluice_flag = jsluice_flag or s.jsluice_secret_flag
        retire_findings.extend(getattr(s, "retire_findings", []) or [])
        retire_high += getattr(s, "retire_high", 0)

    if outdir is not None:
        try:
            from . import rubedo as _rep
            _, spray_rows = _rep.collect_spray(outdir, spray_domains=spray_domains)
            for row in spray_rows:
                if row and row[0]:
                    emails.add(row[0].strip().lower())
            _, file_rows = _rep.collect_files(outdir)
            for fr in file_rows:
                if len(fr) >= 2 and fr[1]:
                    files.setdefault(fr[1], fr[0])
        except Exception as e:  # noqa: BLE001
            print(f"[scan_summary] at-a-glance spray/files collection failed: {e}")

    secrets_high = sorted(set(secrets_high), key=lambda t: (t[0].lower(), t[1]))

    ws = wb.create_sheet("At a Glance")
    ws.sheet_properties.tabColor = "B91C1C"

    def _section(row, title):
        c = ws.cell(row=row, column=1, value=title)
        c.font = SECTION_FONT
        c.fill = SECTION_FILL
        c.alignment = Alignment(horizontal="left", vertical="center")
        ws.cell(row=row, column=2, value="").fill = SECTION_FILL
        return row + 1

    def _count(row, label, value):
        lc = ws.cell(row=row, column=1, value=label)
        lc.font = COUNT_LABEL_FONT
        vc = ws.cell(row=row, column=2, value=value)
        vc.font = BODY_FONT
        return row + 1

    r = 1
    title = ws.cell(row=r, column=1, value="At a Glance, FunnelWeb actionable intelligence")
    title.font = Font(name=FONT, size=14, bold=True)
    if any(domains):
        ws.cell(row=r, column=4,
                value="domains: " + ", ".join(d for d in domains if d)).font = BODY_FONT
    r += 2

    r = _section(r, "COUNTS")
    r = _count(r, "Unique Emails", len(emails))
    r = _count(r, "Secrets (HIGH)", len(secrets_high))
    r = _count(r, "Secrets (MED/LOW)", secrets_other)
    r = _count(r, "Documents", documents)
    r = _count(r, "CDN Documents", cdn_documents)
    r = _count(r, "External Docs (off-domain, logged)", external_documents)
    r = _count(r, "JS Endpoints (first-party)", len(ep_first))
    r = _count(r, "JS Endpoints (third-party)", len(ep_third))
    r = _count(r, "JavaScript files (first-party)", len(jsf_first))
    r = _count(r, "JavaScript files (third-party)", len(jsf_third))
    r = _count(r, "Skipped Links", skipped)
    r = _count(r, "Jsluice Secret? (Y/N)", "Y" if jsluice_flag else "N")
    r = _count(r, "Retire.js Findings (vuln JS libs)", len(retire_findings))
    r = _count(r, "Retire.js High/Critical", retire_high)
    r += 1

    r = _section(r, "HIGH-VALUE SECRETS  ([type] value, host, where found)")
    if secrets_by_host:
        ws.cell(row=r, column=1, value="Secret").font = Font(name=FONT, size=FONT_SIZE, bold=True)
        ws.cell(row=r, column=2, value="Host").font = Font(name=FONT, size=FONT_SIZE, bold=True)
        ws.cell(row=r, column=3, value="Where").font = Font(name=FONT, size=FONT_SIZE, bold=True)
        r += 1
        for host, stype, value, where in sorted(secrets_by_host,
                                                key=lambda t: (t[0], t[1].lower(), t[2])):
            label = f"{stype}: " if stype else ""
            ws.cell(row=r, column=1, value=f"{label}{value}").font = BODY_FONT
            ws.cell(row=r, column=2, value=host).font = BODY_FONT
            ws.cell(row=r, column=3, value=where).font = BODY_FONT
            r += 1
    else:
        ws.cell(row=r, column=1, value="(none)").font = BODY_FONT
        r += 1
    r += 1

    r = _section(r, "RETIRE.JS, VULNERABLE JS LIBRARIES  ([sev] component version, advisory)")
    if retire_findings:
        for comp, sev, where, advisory in retire_findings:
            label = f"[{sev}] " if sev else ""
            ws.cell(row=r, column=1, value=f"{label}{comp}").font = BODY_FONT
            ws.cell(row=r, column=3, value=where).font = BODY_FONT
            if advisory:
                ws.cell(row=r, column=4, value=advisory).font = BODY_FONT
            r += 1
    else:
        ws.cell(row=r, column=1, value="(none)").font = BODY_FONT
        r += 1
    r += 1

    r = _section(r, "EXTERNAL DOCUMENTS (off-domain/third-party, URL + referring page; NOT downloaded)")
    if external_doc_list:
        for _url, _src in external_doc_list:
            ws.cell(row=r, column=1, value=_url).font = BODY_FONT
            ws.cell(row=r, column=3, value=_src).font = BODY_FONT
            r += 1
    else:
        ws.cell(row=r, column=1, value="(none)").font = BODY_FONT
        r += 1
    r += 1

    r = _section(r, "UNIQUE EMAILS")
    if emails:
        for e in sorted(emails):
            ws.cell(row=r, column=1, value=e).font = BODY_FONT
            r += 1
    else:
        ws.cell(row=r, column=1, value="(none)").font = BODY_FONT
        r += 1
    r += 1

    r = _section(r, "FILES  (name, source URL)")
    if files:
        for name in sorted(files):
            ws.cell(row=r, column=1, value=name).font = BODY_FONT
            ws.cell(row=r, column=3, value=files[name]).font = BODY_FONT
            r += 1
    else:
        ws.cell(row=r, column=1, value="(none)").font = BODY_FONT
        r += 1

    ws.column_dimensions["A"].width = 48
    ws.column_dimensions["B"].width = 14
    ws.column_dimensions["C"].width = 70
    ws.column_dimensions["D"].width = 40
    ws.freeze_panes = "A2"
    return ws

def _fw_raw_sheet_title(label: str, used: set) -> str:
    """Build an Excel-legal, unique sheet title 'FW - <host> (RAW)'."""
    host = (label or "host").replace(":", "_")
    for ch in "\\/?*[]":
        host = host.replace(ch, "_")
    prefix, suffix = "FW - ", " (RAW)"
    budget = 31 - len(prefix) - len(suffix)
    if len(host) > budget:
        keep = budget - 1
        head = keep // 2
        tail = keep - head
        host = host[:head] + "~" + host[-tail:]
    title = f"{prefix}{host}{suffix}"
    base = title
    n = 2
    while title in used:
        tag = f"~{n}"
        title = base[:31 - len(tag)] + tag
        n += 1
    used.add(title)
    return title

def add_funnelweb_raw_sheets(wb, summaries):
    """One 'FW - <host> (RAW)' tab per crawled FunnelWeb target."""
    if not summaries:
        return
    if not isinstance(summaries, (list, tuple)):
        summaries = [summaries]
    used_titles = set()
    for s in summaries:
        label = getattr(s, "domain", "") or "host"
        ws = wb.create_sheet(_fw_raw_sheet_title(label, used_titles))
        r = 1
        hc = ws.cell(row=r, column=1, value=f"FunnelWeb, {label} (raw findings)")
        hc.font = Font(name=FONT, size=13, bold=True)
        r += 2

        def _section(title, rows, cols):
            nonlocal r
            sc = ws.cell(row=r, column=1, value=title)
            sc.font = HEADER_FONT
            sc.fill = HEADER_FILL
            for ci in range(2, max(2, len(cols)) + 1):
                ws.cell(row=r, column=ci, value="").fill = HEADER_FILL
            r += 1
            for ci, cname in enumerate(cols, start=1):
                cc = ws.cell(row=r, column=ci, value=cname)
                cc.font = Font(name=FONT, size=FONT_SIZE, bold=True)
            r += 1
            if not rows:
                ws.cell(row=r, column=1, value="(none)").font = BODY_FONT
                r += 2
                return
            for row in rows:
                for ci, val in enumerate(row, start=1):
                    ws.cell(row=r, column=ci, value=val).font = BODY_FONT
                r += 1
            r += 1

        emails = sorted(getattr(s, "emails", set()) or [])
        _section("EMAILS", [[e] for e in emails], ["Email"])

        secrets = getattr(s, "secrets_high", []) or []
        _section("SECRETS (high)",
                 [[t, v, w] for (t, v, w) in secrets],
                 ["Type", "Value", "Where"])

        retire = getattr(s, "retire_findings", []) or []
        _section("RETIRE.JS (vulnerable libs)",
                 [[cv, sev, f, adv] for (cv, sev, f, adv) in retire],
                 ["Component/Version", "Severity", "File", "Advisory"])

        js_first = sorted(getattr(s, "js_endpoints_first", set()) or [])
        _section("JS ENDPOINTS (first-party)",
                 [[u] for u in js_first], ["Endpoint"])

        files = getattr(s, "files", {}) or {}
        _section("FILES", [[fn, src] for fn, src in sorted(files.items())],
                 ["File", "Source URL"])

        csec = ws.cell(row=r, column=1, value="COUNTS")
        csec.font = HEADER_FONT
        csec.fill = HEADER_FILL
        r += 1
        for label_, val in (("Emails", len(emails)),
                            ("Secrets (high)", len(secrets)),
                            ("Secrets (other)", getattr(s, "secrets_other_count", 0)),
                            ("Retire.js findings", len(retire)),
                            ("Documents", getattr(s, "documents", 0)),
                            ("JS endpoints (1st)", len(js_first))):
            ws.cell(row=r, column=1, value=label_).font = BODY_FONT
            ws.cell(row=r, column=2, value=val).font = BODY_FONT
            r += 1

        ws.column_dimensions["A"].width = 40
        ws.column_dimensions["B"].width = 50
        ws.column_dimensions["C"].width = 40
        ws.column_dimensions["D"].width = 40
        ws.freeze_panes = "A3"
