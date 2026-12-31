#!/usr/bin/env python3
"""Cloud storage (bucket/blob) enumeration via GrayHatWarfare."""
from __future__ import annotations

import ipaddress
import json
import os
import re
import time
from pathlib import Path

import requests

API_BASE = "https://buckets.grayhatwarfare.com/api/v2"
BUCKETS_URL = f"{API_BASE}/buckets"
FILES_URL = f"{API_BASE}/files"

PROVIDER = {
    "bucket": "AWS S3",
    "container": "Azure Blob",
    "google": "Google Cloud Storage",
    "digitalocean": "DigitalOcean Spaces",
    "aws": "AWS S3",
    "azure": "Azure Blob",
    "gcp": "Google Cloud Storage",
    "dos": "DigitalOcean Spaces",
}

SENSITIVE_HINTS = [
    "backup", "bak", "dump", "sql", "db", "database", ".env", "env.",
    "config", "conf", "secret", "password", "passwd", "creds", "credential",
    "private", "key", ".pem", ".ppk", "id_rsa", "token", "aws", "azure",
    "confidential", "internal", "payroll", "invoice", "ssn", "salary",
    "archive", ".zip", ".tar", ".gz", ".7z", ".rar", "export", "backup",
]

_STORAGE_HOST_RE = re.compile(
    r"([a-z0-9][a-z0-9.\-]{1,62})"
    r"\.(?:s3[.-][a-z0-9\-]*\.amazonaws\.com|s3\.amazonaws\.com"
    r"|blob\.core\.windows\.net|storage\.googleapis\.com"
    r"|[a-z0-9\-]+\.digitaloceanspaces\.com)",
    re.IGNORECASE,
)

class GrayhatError(RuntimeError):
    pass

TIERS = {
    "low":    {"regex": False, "max_keywords": 4,  "file_cap": 200,
               "max_pages": 1,  "exclusions": 0,  "sort": False},
    "medium": {"regex": False, "max_keywords": 8,  "file_cap": 1000,
               "max_pages": 3,  "exclusions": 5,  "sort": False},
    "high":   {"regex": True,  "max_keywords": 16, "file_cap": 1000,
               "max_pages": 10, "exclusions": 15, "sort": True},
    "max":    {"regex": True,  "max_keywords": 32, "file_cap": 1000,
               "max_pages": 50, "exclusions": 999, "sort": True},
}

def tier_settings(tier: str) -> dict:
    return TIERS.get((tier or "low").lower(), TIERS["low"])

def _cache_path(outdir: Path) -> Path:
    return Path(outdir) / ".grayhat_search_cache.json"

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

def divine_files_regex(api_key: str, regex: str, limit: int = 1000,
                       timeout: int = 30, max_pages: int = 1) -> list[dict]:
    """Regex file search (GrayHat Premium+ only)."""
    import base64
    pattern = regex
    if pattern.startswith("^"):
        pattern = pattern[1:]
    if pattern.endswith("$"):
        pattern = pattern[:-1]
    b64 = base64.b64encode(pattern.encode()).decode()
    params = {"keywords": b64, "regexp": 1, "limit": limit}
    return _ghw_get_all(FILES_URL, api_key, params, timeout, "files", max_pages)

def _headers(api_key: str) -> dict:
    return {"Authorization": f"Bearer {api_key}"}

_ghw_call_count = 0

def _count_call():
    global _ghw_call_count
    _ghw_call_count += 1

def _ghw_get(url: str, api_key: str, params: dict, timeout: int,
             result_key: str, _max_retries: int = 4) -> list[dict]:
    """GET a GrayHat endpoint with bounded back-off on 429/503 and network errors."""
    import time
    delay = 2.0
    for attempt in range(_max_retries + 1):
        try:
            resp = requests.get(url, headers=_headers(api_key), params=params, timeout=timeout)
        except (requests.Timeout, requests.ConnectionError) as e:
            if attempt < _max_retries:
                print(f"[grayhat] network error ({type(e).__name__}), backing off "
                      f"{delay:.0f}s (retry {attempt + 1}/{_max_retries})")
                time.sleep(delay)
                delay = min(delay * 2, 60.0)
                continue
            raise
        if resp.status_code in (429, 503) and attempt < _max_retries:
            ra = resp.headers.get("Retry-After")
            try:
                wait = min(float(ra), 60.0) if ra else delay
            except ValueError:
                wait = delay
            print(f"[grayhat] {resp.status_code} rate-limited, backing off "
                  f"{wait:.0f}s (retry {attempt + 1}/{_max_retries})")
            time.sleep(wait)
            delay = min(delay * 2, 60.0)
            continue
        _count_call()
        resp.raise_for_status()
        return resp.json().get(result_key, []) or []
    return []

def harvest_storage_hostnames(outdir: Path) -> list[str]:
    """Pull candidate bucket names from prior recon output."""
    candidates: set[str] = set()
    patterns = ["dnsrecon_*.txt", "results.json", "subdomains_*.csv",
                "dnsrecon_*.json"]
    for pat in patterns:
        for p in outdir.glob(pat):
            try:
                text = p.read_text(errors="replace")
            except OSError:
                continue
            for m in _STORAGE_HOST_RE.finditer(text):
                name = m.group(1).split(".")[0]
                if name and len(name) > 2 and name not in ("www", "s3"):
                    candidates.add(name.lower())
    return sorted(candidates)

def _ghw_get_all(url: str, api_key: str, params: dict, timeout: int,
                 result_key: str, max_pages: int = 1) -> list[dict]:
    """Offset-paged GET across up to `max_pages` pages."""
    per_page = min(int(params.get("limit", 100) or 100), 1000)
    params = dict(params)
    params["limit"] = per_page
    out: list[dict] = []
    for page in range(max(1, max_pages)):
        params["start"] = page * per_page
        batch = _ghw_get(url, api_key, params, timeout, result_key)
        out.extend(batch)
        if len(batch) < per_page:
            break
    return out

def search_buckets(api_key: str, keyword: str, limit: int = 100,
                   timeout: int = 30, max_pages: int = 1) -> list[dict]:
    """Search buckets by keyword and return raw bucket dicts."""
    params = {"keywords": keyword, "limit": limit}
    return _ghw_get_all(BUCKETS_URL, api_key, params, timeout, "buckets", max_pages)

def search_files(api_key: str, keyword: str = "", buckets: str = "",
                 limit: int = 1000, timeout: int = 30,
                 max_pages: int = 1) -> list[dict]:
    """Search files by keyword and/or specific bucket(s) and return raw file dicts."""
    params: dict = {"limit": limit}
    if keyword:
        params["keywords"] = keyword
    if buckets:
        params["buckets"] = buckets
    return _ghw_get_all(FILES_URL, api_key, params, timeout, "files", max_pages)

def _is_sensitive(filename: str, fullpath: str = "") -> str:
    hay = (filename + " " + fullpath).lower()
    for hint in SENSITIVE_HINTS:
        if hint in hay:
            return "Y"
    return ""

def _provider(bucket_type: str) -> str:
    return PROVIDER.get((bucket_type or "").lower(), bucket_type or "unknown")

def _bucket_key(b: dict) -> str:
    """Stable identifier for a GrayHatWarfare bucket record, across API shapes."""
    base = (b.get("bucket") or b.get("url")
            or (str(b.get("id")) if b.get("id") is not None else "") or "")
    container = str(b.get("container") or "").strip("/")
    if base and container and not base.rstrip("/").endswith("/" + container):
        return f"{base.rstrip('/')}/{container}"
    return base

def _bucket_filecount(b: dict):
    """File count across record shapes, or 0 when none is present."""
    for k in ("fileCount", "num_files", "files_count"):
        if b.get(k) is not None:
            return b.get(k)
    return 0

def _write_buckets_csv(path: Path, buckets_by_url: dict) -> None:
    """Write the harvested bucket inventory to CSV."""
    import csv
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["Provider", "Bucket URL", "Status", "File Count",
                    "First Discovered"])
        for bkey, b in sorted(buckets_by_url.items()):
            w.writerow([_provider(b.get("type", "")), bkey,
                        b.get("status", ""),
                        _bucket_filecount(b) or "",
                        b.get("first_discovered", "")])

_MAGIC_DNS_SUFFIXES = (
    ".nip.io", ".sslip.io", ".xip.io", ".traefik.me", ".localtest.me",
    ".lvh.me", ".vcap.me", ".local",
)


def _is_ip_or_magic_dns(host: str) -> bool:
    """True if `host` is a bare IP literal or a magic wildcard-DNS host."""
    h = (host or "").strip().lower().rstrip(".")
    if not h:
        return False
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        pass
    return any(h.endswith(s) for s in _MAGIC_DNS_SUFFIXES)


def transmute(domain: str, outdir, command_log,
            company: str = "", api_key: str = "",
            file_cap_per_bucket: int = 1000, tier: str = "low",
            file_prompt_threshold: int = 500, assume_yes: bool = False,
            ledger=None, dry_run: bool = False) -> Path | None:
    """Run GHW enumeration for a domain and write raw JSON plus cleaned CSVs."""
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    _ghw_start = _ghw_call_count
    safe = domain.replace("/", "_")

    ts = tier_settings(tier)
    cache = _load_cache(outdir)

    api_key = api_key or os.getenv("GRAYHAT_API_KEY", "")
    if not api_key:
        print("[grayhat] no API key (grayhat_api_key / GRAYHAT_API_KEY), skipping")
        return None
    if ledger is not None and not ledger.gate("grayhat", 1):
        print(f"[grayhat] grayhat budget reached (held by policy); skipping bucket "
              f"search for {domain}")
        return None

    keywords: list[str] = []
    if _is_ip_or_magic_dns(domain):
        print(f"[grayhat] target '{domain}' is an IP / wildcard-DNS host; not "
              f"deriving bucket keywords from it (would be junk). Using company "
              f"name + harvested hostnames only.")
    else:
        keywords.append(domain)
        base = domain.split(".")[0]
        if base and base != domain:
            keywords.append(base)
    if company:
        keywords.append(company)
    harvested = harvest_storage_hostnames(outdir)
    keywords.extend(harvested)
    seen, kw = set(), []
    for k in keywords:
        kl = k.strip().lower()
        if kl and kl not in seen:
            seen.add(kl)
            kw.append(kl)
    if not kw:
        print(f"[grayhat] no meaningful search keyword for '{domain}' (IP / "
              f"wildcard-DNS target with no company name and no harvested "
              f"hostnames); skipping bucket search, nothing to spend credits on.")
        return None
    if len(kw) > ts["max_keywords"]:
        print(f"[grayhat] tier '{tier}': capping {len(kw)} keywords to "
              f"{ts['max_keywords']} (conserving API budget)")
        kw = kw[:ts["max_keywords"]]

    with open(command_log, "a") as log:
        log.write(f"grayhatwarfare tier={tier} buckets/files keywords={kw}\n")
    if dry_run:
        print(f"[dry-run] grayhat ({tier}) search for {domain}: keywords={kw}")
        return None

    print(f"[grayhat] tier '{tier}' | searching {len(kw)} keyword(s): {', '.join(kw)}")
    if harvested:
        print(f"[grayhat] (incl. {len(harvested)} bucket name(s) harvested from recon)")

    def _grayhat_budget_left() -> bool:
        """True if at least one more GrayHat API call fits under the cap."""
        if ledger is None:
            return True
        spent_this_pass = _ghw_call_count - _ghw_start
        return not ledger.would_exceed("grayhat", spent_this_pass + 1)

    buckets_by_url: dict[str, dict] = {}
    raw_buckets: list[dict] = []
    for k in kw:
        ckey = f"buckets:{k}"
        if ckey in cache:
            found = cache[ckey]
            print(f"[grayhat] '{k}': {len(found)} bucket(s) from cache (no credit spent)")
        else:
            if not _grayhat_budget_left():
                print(f"[grayhat] credit cap reached; stopping keyword search "
                      f"(partial coverage, {len(buckets_by_url)} bucket(s) so far).")
                break
            try:
                found = search_buckets(api_key, k, max_pages=ts["max_pages"])
            except requests.RequestException as e:
                print(f"[grayhat] bucket search '{k}' failed: {e}")
                continue
            cache[ckey] = found
        raw_buckets.extend(found)
        for b in found:
            key = _bucket_key(b)
            if key and key not in buckets_by_url:
                buckets_by_url[key] = b
    _save_cache(outdir, cache)

    buckets_csv = outdir / f"grayhat_{safe}.buckets.csv"
    _write_buckets_csv(buckets_csv, buckets_by_url)

    from .sensitive_patterns import categorize, SENSITIVE_REGEXES

    file_cap = ts["file_cap"]
    total_available = sum(
        (_bucket_filecount(b) or 0)
        for b in buckets_by_url.values())
    sensitive_only = False
    if total_available > file_prompt_threshold and not assume_yes:
        print(f"[grayhat] {total_available:,} files across "
              f"{len(buckets_by_url)} bucket(s) (> {file_prompt_threshold} threshold).")
        try:
            ans = input("[grayhat] pull (a)ll files, or just (s)ensitive-flagged? "
                        "[a/S]: ").strip().lower()
        except EOFError:
            ans = "s"
        sensitive_only = (ans != "a")
        print(f"[grayhat] pulling {'sensitive-flagged only' if sensitive_only else 'all'} files")

    raw_files: list[dict] = []
    files_rows: list[dict] = []
    seen_files = set()

    def _record(f: dict, bucket_url: str, provider: str):
        fn = f.get("filename", "")
        fp = f.get("fullPath", f.get("full_path", ""))
        furl = f.get("url", "")
        if furl in seen_files:
            return
        seen_files.add(furl)
        cat = categorize(fn, fp)
        if sensitive_only and not cat:
            return
        files_rows.append({
            "provider": provider, "bucket": bucket_url,
            "filename": fn, "fullpath": fp, "file_url": furl,
            "size": f.get("size", ""),
            "sensitive": "Y" if cat else "",
            "category": cat,
        })

    for bkey, b in buckets_by_url.items():
        if not _grayhat_budget_left():
            print(f"[grayhat] credit cap reached; stopping file listing "
                  f"(partial coverage, {len(files_rows)} file(s) so far).")
            break
        prov = _provider(b.get("type", ""))
        try:
            files = search_files(api_key, buckets=bkey, limit=file_cap,
                                 max_pages=ts["max_pages"])
        except requests.RequestException as e:
            print(f"[grayhat] file listing for {bkey} failed: {e}")
            files = []
        raw_files.extend(files)
        for f in files:
            _record(f, bkey, prov)
        total = _bucket_filecount(b) or len(files)
        if isinstance(total, int) and total > len(files):
            print(f"[grayhat] {bkey}: listed {len(files)} of {total} files "
                  f"(tier '{tier}' cap; full contents at the bucket URL)")

    if ts["regex"]:
        print(f"[grayhat] tier '{tier}': running {len(SENSITIVE_REGEXES)} "
              f"regex sensitive-file searches (best-shot-first)")
        regex_unauthorized = False
        for rgx in SENSITIVE_REGEXES:
            ckey = f"regex:{rgx}"
            if ckey in cache:
                found = cache[ckey]
            else:
                if not _grayhat_budget_left():
                    print("[grayhat] credit cap reached; stopping regex phase "
                          "(partial coverage).")
                    break
                try:
                    found = divine_files_regex(api_key, rgx, limit=file_cap,
                                               max_pages=ts["max_pages"])
                except requests.RequestException as e:
                    status = getattr(getattr(e, "response", None), "status_code", None)
                    if status == 401:
                        print("[grayhat] regex search is a GrayHat Premium+ feature "
                              "and this API key's plan doesn't include it (401). "
                              "Skipping the regex sensitive-file phase, keyword "
                              "results above are unaffected.")
                        regex_unauthorized = True
                        break
                    print(f"[grayhat] regex '{rgx}' failed: {e}")
                    continue
                cache[ckey] = found
            raw_files.extend(found)
            for f in found:
                _record(f, f.get("bucket", ""), _provider(f.get("type", "")))
        if not regex_unauthorized:
            _save_cache(outdir, cache)

    if ts["sort"]:
        files_rows.sort(key=lambda r: (0 if r["sensitive"] else 1,
                                       r.get("category", "")))

    raw_path = outdir / f"grayhat_{safe}.raw.json"
    raw_path.write_text(json.dumps(
        {"keywords": kw, "buckets": raw_buckets, "files": raw_files}, indent=2))

    import csv
    files_csv = outdir / f"grayhat_{safe}.files.csv"
    with open(files_csv, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["Provider", "Bucket URL", "Filename", "Full Path",
                    "File URL", "Size", "Sensitive", "Category"])
        for r in files_rows:
            w.writerow([r["provider"], r["bucket"], r["filename"],
                        r["fullpath"], r["file_url"], r["size"], r["sensitive"],
                        r.get("category", "")])

    n_sensitive = sum(1 for r in files_rows if r["sensitive"])
    print(f"[\u2713] grayhat: {len(buckets_by_url)} bucket(s), "
          f"{len(files_rows)} file(s) listed"
          + (f", {n_sensitive} flagged sensitive" if n_sensitive else ""))
    print(f"    buckets -> {buckets_csv}")
    print(f"    files   -> {files_csv}")

    if ledger is not None:
        calls = _ghw_call_count - _ghw_start
        if calls:
            try:
                ledger.record("grayhat", calls, kind="estimated",
                              note=f"{calls} API search(es) / {domain}")
            except Exception as e:  # noqa: BLE001
                print(f"[grayhat] {e}")
    return buckets_csv
