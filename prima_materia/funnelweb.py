"""FunnelWeb crawler runner and output ingest."""
from __future__ import annotations

import csv
import html
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

def _confirm_seed_url(domain: str, timeout: int = 10) -> str:
    """Return a start URL that responds on https or http, or '' if neither does."""
    import subprocess as _sp
    if domain.startswith(("http://", "https://")):
        return domain
    for scheme in ("https", "http"):
        url = f"{scheme}://{domain}"
        try:
            res = _sp.run(["curl", "-s", "-k", "-o", "/dev/null", "-w",
                           "%{http_code}", "--max-time", str(timeout), url],
                          capture_output=True, text=True, errors="replace", timeout=timeout + 5)
            code = (res.stdout or "").strip()
            if code and code != "000":
                return url
        except (OSError, _sp.TimeoutExpired):
            continue
    return ""

def coagula_command(domain: str, script: str, workers: int = 0,
                  rate_limit: float = 0.0, proxy: str = "",
                  start_url: str = "", stealth: bool = False) -> list[str]:
    if not start_url:
        start_url = domain if domain.startswith(("http://", "https://")) else f"https://{domain}"
    cmd = [sys.executable, script, "--url", start_url]
    if workers and workers > 0:
        cmd += ["--workers", str(workers)]
    if rate_limit and rate_limit > 0:
        cmd += ["--rate-limit", str(rate_limit)]
    if proxy:
        cmd += ["--proxy", proxy]
    if stealth:
        cmd += ["--stealth"]
    return cmd

def run_funnelweb(domain: str, outdir: Path, command_log: Path,
                  script: str = "FunnelWeb.py", workers: int = 0,
                  rate_limit: float = 0.0, proxy: str = "",
                  stealth: bool = False,
                  dry_run: bool = False) -> bool:
    """Launch FunnelWeb against one target, writing its output tree into outdir."""
    script_path = shutil.which(script) or str(Path(script).resolve())

    start_url = domain if dry_run else _confirm_seed_url(domain)
    if not dry_run and not start_url:
        from . import scribe as audit
        msg = (f"target '{domain}' did not respond on https or http, "
               f"FunnelWeb not launched (no reachable seed URL)")
        print(f"[funnelweb] {msg}")
        try:
            audit.append_error(outdir, "funnelweb", msg, completed=False)
        except Exception:  # noqa: BLE001
            pass
        return False

    cmd = coagula_command(domain, script_path, workers=workers,
                        rate_limit=rate_limit, proxy=proxy, start_url=start_url,
                        stealth=stealth)

    with open(command_log, "a") as log:
        log.write(f"(cwd={outdir}) " + " ".join(cmd) + "\n")
    if dry_run:
        print("[dry-run] (cwd=%s)" % outdir, " ".join(cmd))
        return True

    if not Path(script_path).is_file():
        print(f"[funnelweb] script not found: {script}, skipping")
        return False

    env = dict(os.environ)
    script_dir = str(Path(script_path).resolve().parent)
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = (script_dir + os.pathsep + existing_pp) if existing_pp else script_dir

    print(f"[funnelweb] crawling {domain}, Ctrl-C stops it cleanly")
    subprocess.run(cmd, cwd=str(outdir), env=env, check=False)
    return True

def _target_label(target: str) -> str:
    """Return the URL's netloc (including port) as the target label."""
    from urllib.parse import urlparse
    t = target.strip()
    if "://" not in t:
        t = "https://" + t
    netloc = urlparse(t).netloc
    return netloc or target.strip()

def run_funnelweb_multi(targets, outdir: Path, command_log: Path,
                        script: str = "FunnelWeb.py", workers: int = 0,
                        rate_limit: float = 0.0, proxy: str = "",
                        stealth: bool = False,
                        dry_run: bool = False) -> list:
    """Run FunnelWeb against many targets one at a time and return the launched labels."""
    launched = []
    seen = set()
    for target in targets:
        label = _target_label(target)
        if not label or label in seen:
            continue
        seen.add(label)
        print(f"[funnelweb] === target {len(launched)+1}: {label} ===")
        while True:
            try:
                ok = run_funnelweb(target, outdir, command_log, script=script,
                                   workers=workers, rate_limit=rate_limit,
                                   proxy=proxy, stealth=stealth, dry_run=dry_run)
                if ok:
                    launched.append(label)
                break
            except KeyboardInterrupt:
                from .quench import _prompt_multitarget_menu
                act = _prompt_multitarget_menu("funnelweb", label)
                if act == "this":
                    print(f"[funnelweb] skipped '{label}', next target.")
                    break
                if act == "retry":
                    print(f"[funnelweb] retrying '{label}'…")
                    continue
                if act == "tool":
                    print("[funnelweb] skipping the rest of funnelweb.")
                    return launched
                if act == "quit":
                    raise
    if not launched:
        print("[funnelweb] no reachable targets crawled")
    else:
        print(f"[funnelweb] crawled {len(launched)} target(s): "
              f"{', '.join(launched)}")
    return launched

def _is_first_party(url: str, base_domains: list[str]) -> bool:
    """True if the URL's host is one of the target domains or a subdomain."""
    try:
        host = urlparse(url).netloc.lower().split(":")[0]
    except Exception:
        return False
    for b in base_domains:
        b = b.lower().split(":")[0]
        if host == b or host.endswith("." + b):
            return True
    return False

def _path_key(url: str) -> str:
    """Canonical dedup key of scheme+host+path, dropping the query string."""
    try:
        p = urlparse(html.unescape(url))
        host = p.netloc.lower()
        path = p.path or "/"
        return f"{p.scheme.lower()}://{host}{path}"
    except Exception:
        return url

@dataclass
class FunnelWebSummary:
    """Deduplicated, actionable rollup of one FunnelWeb report.csv."""
    domain: str = ""
    emails: set = field(default_factory=set)
    files: dict = field(default_factory=dict)
    secrets_high: list = field(default_factory=list)
    secrets_other_count: int = 0
    js_endpoints_first: set = field(default_factory=set)
    js_endpoints_third: set = field(default_factory=set)
    js_files_first: set = field(default_factory=set)
    js_files_third: set = field(default_factory=set)
    documents: int = 0
    cdn_documents: int = 0
    external_documents: int = 0
    external_doc_list: list = field(default_factory=list)
    skipped_links: int = 0
    jsluice_secret_flag: bool = False
    retire_findings: list = field(default_factory=list)
    retire_high: int = 0

def ingest_report(report_csv: Path, base_domains: list[str]) -> FunnelWebSummary:
    """Parse a FunnelWeb report.csv into a deduplicated summary."""
    s = FunnelWebSummary(domain=base_domains[0] if base_domains else "")
    if not Path(report_csv).is_file():
        return s
    with open(report_csv, newline="", encoding="utf-8", errors="replace") as f:
        reader = csv.reader(f)
        try:
            next(reader)
        except StopIteration:
            return s
        for row in reader:
            if len(row) < 2:
                continue
            while len(row) < 5:
                row.append("")
            cat, detail, source, local, notes = row[:5]
            detail = html.unescape(detail)
            source = html.unescape(source)

            if cat == "Email":
                s.emails.add(detail.strip().lower())
            elif cat in ("Secret", "API Key"):
                conf = "LOW"
                stype = "API Key" if cat == "API Key" else ""
                if notes.startswith("["):
                    conf = notes[1:notes.find("]")] if "]" in notes else "LOW"
                    after = notes[notes.find("]") + 1:].strip()
                    stype = after.split(" (entropy")[0].strip() or stype
                if conf.upper() == "HIGH":
                    s.secrets_high.append((stype, detail, local or source))
                else:
                    s.secrets_other_count += 1
            elif cat == "JS Endpoint":
                key = _path_key(detail)
                if _is_first_party(detail, base_domains):
                    s.js_endpoints_first.add(key)
                else:
                    s.js_endpoints_third.add(key)
            elif cat == "JavaScript":
                key = _path_key(source or detail)
                if _is_first_party(source or detail, base_domains):
                    s.js_files_first.add(key)
                else:
                    s.js_files_third.add(key)
            elif cat == "Document":
                s.documents += 1
                if detail:
                    s.files[detail] = source
            elif cat == "CDN Document":
                s.cdn_documents += 1
                if detail:
                    s.files[detail] = source
            elif cat == "External Document":
                s.external_documents += 1
                s.external_doc_list.append((detail, source))
            elif cat == "Skipped Link":
                s.skipped_links += 1
            elif cat == "Retire.js Finding":
                sev = (notes[1:notes.find("]")].upper()
                       if notes.startswith("[") and "]" in notes else "")
                s.retire_findings.append((detail, sev, source, local))
                if sev in ("HIGH", "CRITICAL"):
                    s.retire_high += 1
    js_secrets = Path(report_csv).parent / "js" / "jsluice_secrets.txt"
    try:
        s.jsluice_secret_flag = js_secrets.is_file() and js_secrets.stat().st_size > 0
    except OSError:
        s.jsluice_secret_flag = False
    return s

def find_report(engagement_dir: Path, target_label: str) -> Path | None:
    """Locate FunnelWeb's CSV for a target under the engagement dir."""
    base = Path(engagement_dir) / target_label
    for name in ("raw.csv", "report.csv"):
        cand = base / name
        if cand.is_file():
            return cand
    return None

def reconstruct_summaries_from_disk(engagement_dir: Path) -> list["FunnelWebSummary"]:
    """Rebuild the At-a-Glance summaries by scanning the engagement dir on disk."""
    eng = Path(engagement_dir)
    summaries: list[FunnelWebSummary] = []
    seen: set[str] = set()
    for csv_name in ("raw.csv", "report.csv"):
        for report_csv in sorted(eng.glob(f"*/{csv_name}")):
            label = report_csv.parent.name
            if label in seen:
                continue
            seen.add(label)
            summary = ingest_report(report_csv, [label])
            try:
                summary.domain = label
            except AttributeError:
                pass
            summaries.append(summary)
    return summaries
