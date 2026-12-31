"""CVE enrichment for discovered technologies using vulnx."""
from __future__ import annotations

import csv

import json
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

def cvemap_available() -> bool:
    return shutil.which("vulnx") is not None

_SKIP_TECH = {
    "html", "css", "javascript", "json", "xml", "http", "https", "html5",
    "gzip", "chunked", "utf-8", "cloudflare", "amazon", "google",
    "cpe",
}

# Multi-word tech names -> vulnx vendor:product (or "" to drop).
_PRODUCT_ALIASES = {
    "apache tomcat": "apache:tomcat",
    "apache http server": "apache:http_server",
    "apache httpd": "apache:http_server",
    "microsoft iis": "microsoft:iis",
    "microsoft-iis": "microsoft:iis",
    "iis": "microsoft:iis",
    "microsoft asp.net": "microsoft:asp.net",
    "asp.net": "microsoft:asp.net",
    "font awesome": "",
    "google font api": "",
    "google analytics": "",
}
# Generic trailing descriptor words.
_GENERIC_PRODUCT_WORDS = {
    "server", "http", "https", "framework", "engine", "cms", "web",
    "ui", "manager", "services", "service", "suite", "platform", "api",
    "console", "gateway", "studio", "portal", "tools",
}

@dataclass
class CVEHit:
    product: str = ""
    cve_id: str = ""
    severity: str = ""
    cvss: str = ""
    epss: str = ""
    is_kev: bool = False
    has_poc: bool = False
    has_template: bool = False
    description: str = ""

    def as_row(self) -> list:
        flags = []
        if self.is_kev:
            flags.append("KEV")
        if self.has_poc:
            flags.append("PoC")
        if self.has_template:
            flags.append("nuclei")
        return [self.product, self.cve_id, self.severity, self.cvss, self.epss,
                ", ".join(flags), self.description[:200]]

def _clean_products(techs: list[str]) -> list[str]:
    """Normalize and dedupe technology names into query strings."""
    seen, out = set(), []
    for t in techs:
        if not t:
            continue
        head = re.split(r"[:/]", t.strip(), 1)[0]
        head = re.sub(r"\([^)]*\)", " ", head)
        phrase = re.sub(r"[^a-z0-9. _-]", "", head.lower()).strip()
        if not phrase:
            continue
        if phrase in _PRODUCT_ALIASES:
            q = _PRODUCT_ALIASES[phrase]
        else:
            toks = phrase.split()
            if len(toks) == 1:
                q = toks[0]
            elif toks[-1] in _GENERIC_PRODUCT_WORDS:
                q = "_".join(toks)
            else:
                q = toks[-1]
        if not q or q in _SKIP_TECH or len(q) < 2:
            continue
        if q not in seen:
            seen.add(q)
            out.append(q)
    return out

def _parse_cpe(cpe: str) -> tuple[str, str, str] | None:
    """Parse a CPE URI into (vendor, product, version)."""
    s = cpe.strip()
    low = s.lower()
    if low.startswith("cpe:2.3:"):
        parts = s.split(":")
        if len(parts) < 5:
            return None
        vendor, product = parts[3], parts[4]
        version = parts[5] if len(parts) >= 6 else ""
    elif low.startswith("cpe:/"):
        parts = s[5:].split(":")
        if len(parts) < 3:
            return None
        vendor, product = parts[1], parts[2]
        version = parts[3] if len(parts) >= 4 else ""
    else:
        return None
    if version in ("*", "-"):
        version = ""
    return vendor, product, version

def _cpe_query(vendor: str, product: str) -> str:
    """Build a vulnx --product query from a CPE vendor/product pair."""
    v = re.sub(r"[^a-z0-9._-]", "", vendor.strip().lower())
    p = re.sub(r"[^a-z0-9._-]", "", product.strip().lower())
    if not p or p in _SKIP_TECH or len(p) < 2:
        return ""
    if v and v not in _SKIP_TECH and len(v) >= 2:
        return f"{v}:{p}"
    return p

def collect_technologies(outdir: Path) -> list[str]:
    """Gather the unique technology list from httpx tech-detect + shodan CPEs +
    FunnelWeb's crawl (server/CDN/framework signals). FunnelWeb crawls the live
    app and detects infrastructure/tech its passive fingerprint misses, so its
    findings are a real third source of products to CVE-map."""
    raw_techs: list[str] = []     # free-form names, normalized by _clean_products
    cpe_queries: list[str] = []   # vendor:product parsed from CPEs, already clean

    try:
        from .prospect import solve_httpx
        for row in solve_httpx(outdir / "httpx_output.jsonl"):
            tv = row.get("tech") or ""
            for t in re.split(r"[,;]", tv):
                if t.strip():
                    raw_techs.append(t.strip())
    except Exception as e:  # noqa: BLE001
        print(f"[cvemap] httpx technology collection failed: {e}")

    for p in outdir.glob("shodan_*.csv"):
        try:
            with open(p, newline="", encoding="utf-8", errors="replace") as f:
                r = csv.DictReader(f)
                for row in r:
                    cpev = row.get("CPEs") or row.get("cpes") or ""
                    for cpe in re.split(r"[,;]", cpev):
                        cpe = cpe.strip()
                        parsed = _parse_cpe(cpe)
                        if parsed:
                            q = _cpe_query(parsed[0], parsed[1])
                            if q:
                                cpe_queries.append(q)
                        elif cpe:
                            raw_techs.append(cpe)
        except OSError:
            pass

    raw_techs += collect_funnelweb_technologies(outdir)

    # CPE-derived vendor:product queries are the most precise, so list them
    # first; dedupe against the normalized free-form names.
    seen: set[str] = set()
    out: list[str] = []
    for q in cpe_queries + _clean_products(raw_techs):
        if q and q not in seen:
            seen.add(q)
            out.append(q)
    return out

_FW_TECH_CATEGORIES = {
    "technology", "technologies", "tech", "server", "cdn", "framework",
    "powered-by", "x-powered-by", "generator", "software", "waf", "webserver",
}

def collect_funnelweb_technologies(outdir: Path) -> list[str]:
    """Read FunnelWeb CSV files and pull technology-relevant rows."""
    import csv
    found: list[str] = []
    candidates: list = []
    for pat in ("funnelweb_*/raw.csv", "*/raw.csv",
                "funnelweb_*/report.csv", "*/report.csv"):
        candidates += sorted(outdir.glob(pat))
    seen_dirs = set()
    for p in candidates:
        parent = p.parent.resolve()
        if parent in seen_dirs:
            continue
        seen_dirs.add(parent)
        try:
            with open(p, newline="", encoding="utf-8", errors="replace") as f:
                r = csv.reader(f)
                header = next(r, None)
                ci, di = 0, 1
                if header:
                    low = [h.strip().lower() for h in header]
                    if "category" in low:
                        ci = low.index("category")
                    if "detail" in low:
                        di = low.index("detail")
                for row in r:
                    if len(row) <= max(ci, di):
                        continue
                    cat = (row[ci] or "").strip().lower()
                    detail = (row[di] or "").strip()
                    if not detail:
                        continue
                    if cat in _FW_TECH_CATEGORIES or cat.startswith("header:"):
                        detail = re.sub(r"^header:\s*", "", detail, flags=re.I)
                        found.append(detail)
        except (OSError, StopIteration):
            pass
    return found

def run_product(product: str, timeout: int = 60, limit: int = 50) -> list[CVEHit]:
    """Query vulnx for one product and return parsed CVE hits."""
    cmd = ["vulnx", "search", "--product", product, "--json", "--limit", str(limit)]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                              timeout=timeout)
    except subprocess.TimeoutExpired:
        print(f"[cvemap] {product}: timed out")
        return []
    except OSError as e:
        print(f"[cvemap] failed to run: {e}")
        return []

    if proc.returncode != 0:
        err = [ln for ln in (proc.stderr or "").splitlines() if ln.strip()]
        if err:
            print(f"[cvemap] {product}: vulnx exited {proc.returncode}: {err[-1][:160]}")
    out = proc.stdout or ""
    hits: list[CVEHit] = []
    records = []
    total = None
    out = out.strip()
    if not out:
        return []
    try:
        parsed = json.loads(out)
        if isinstance(parsed, list):
            records = parsed
        elif isinstance(parsed, dict):
            for _key in ("results", "data", "hits", "cves", "vulnerabilities"):
                if isinstance(parsed.get(_key), list):
                    records = parsed[_key]
                    break
            else:
                records = [parsed]
            if isinstance(parsed.get("total"), int):
                total = parsed["total"]
    except ValueError:
        for line in out.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except ValueError:
                continue

    for rec in records:
        if not isinstance(rec, dict):
            continue
        cve_id = rec.get("cve") or rec.get("cve_id") or rec.get("id") or ""
        if not cve_id:
            continue
        sev = (rec.get("severity") or rec.get("cvss_severity") or "").upper()
        cvss = str(rec.get("cvss_score") or rec.get("cvss") or "")
        epss_obj = rec.get("epss")
        if isinstance(epss_obj, dict):
            epss = str(epss_obj.get("epss_score") or epss_obj.get("score") or "")
        else:
            epss = str(rec.get("epss_score") or epss_obj or "")
        excl = rec.get("exploitation")
        excl = excl if isinstance(excl, dict) else {}
        is_kev = bool(rec.get("is_kev") or rec.get("is_vkev")
                      or excl.get("known_exploited") or (rec.get("kev") or {}))
        has_poc = bool(rec.get("is_poc") or excl.get("public_exploit")
                       or rec.get("poc") or rec.get("pocs"))
        has_template = bool(rec.get("is_template") or rec.get("nuclei_template")
                            or rec.get("is_nuclei") or excl.get("nuclei_template"))
        desc = rec.get("cve_description") or rec.get("description") or ""
        hits.append(CVEHit(product=product, cve_id=cve_id, severity=sev,
                           cvss=cvss, epss=epss, is_kev=is_kev, has_poc=has_poc,
                           has_template=has_template, description=desc))
    if total and total > len(records):
        print(f"[cvemap] {product}: showing {len(records)} of {total} CVE(s) "
              f"(raise --limit for more)")
    return hits

def transmute(outdir: Path, command_log: Path, max_products: int = 40,
            dry_run: bool = False) -> list[CVEHit]:
    """Collect discovered tech, query vulnx for each, and write a findings CSV."""
    outdir = Path(outdir)
    if not cvemap_available():
        print("[cvemap] vulnx not installed, skipping tech CVE lookup "
              "(go install github.com/projectdiscovery/vulnx/v2/cmd/vulnx@latest)")
        return []

    products = collect_technologies(outdir)
    if not products:
        print("[cvemap] no technologies discovered yet (need httpx tech-detect "
              "or shodan CPEs first)")
        return []
    products = products[:max_products]
    print(f"[cvemap] looking up CVEs for {len(products)} discovered tech "
          f"(vulnx, anonymous): {', '.join(products[:10])}"
          f"{'...' if len(products) > 10 else ''}")

    with open(command_log, "a") as log:
        log.write(f"# cvemap over {len(products)} discovered products\n")
    if dry_run:
        for p in products:
            print(f"[dry-run] vulnx search --product {p} --json")
        return []

    all_hits: list[CVEHit] = []
    for prod in products:
        hits = run_product(prod)
        if hits:
            all_hits.extend(hits)
            kev = sum(1 for h in hits if h.is_kev)
            print(f"[cvemap] {prod}: {len(hits)} CVE(s)"
                  f"{f', {kev} KEV' if kev else ''}")

    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

    def _epss_val(h):
        try:
            return -float(h.epss)
        except (ValueError, TypeError):
            return 0.0
    all_hits.sort(key=lambda h: (not h.is_kev, sev_rank.get(h.severity, 4), _epss_val(h)))

    out_csv = outdir / "cvemap_findings.csv"
    import csv as _csv
    with open(out_csv, "w", newline="", encoding="utf-8") as f:
        w = _csv.writer(f)
        w.writerow(["Product", "CVE", "Severity", "CVSS", "EPSS", "Flags",
                    "Description"])
        for h in all_hits:
            w.writerow(h.as_row())
    kev_total = sum(1 for h in all_hits if h.is_kev)
    print(f"[cvemap] {len(all_hits)} total CVE(s), {kev_total} KEV "
          f"-> cvemap_findings.csv")
    return all_hits
