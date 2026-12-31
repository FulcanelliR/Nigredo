# nigredo, a two-engine recon and active-scan orchestrator for authorized
# penetration testing.
# Copyright (C) 2026 Fulcanelli Rosetta
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, either version 3 of the License, or (at your option) any
# later version. It is distributed WITHOUT ANY WARRANTY; see the GNU AGPL for
# details <https://www.gnu.org/licenses/>.
"""Opt-in, cost-guarded off-target wordlist from HTTPArchive on BigQuery."""
from __future__ import annotations

import sys
from pathlib import Path
from typing import List, Optional
from urllib.parse import urlsplit

GiB = 1024 ** 3
TiB = 1024 ** 4

DEFAULT_TABLE = "httparchive.crawl.requests"
DEFAULT_CLIENT = "desktop"


def host_slug(host: str) -> str:
    """Sanitize a host into a filename-safe slug shared by every per-host artifact."""
    return "".join(c if (c.isalnum() or c in ".-_") else "_" for c in (host or "").lower())


def wordlist_filename(prefix: str, host: str) -> str:
    """Build a per-host artifact filename of the form '<prefix>_<host-slug>.txt'."""
    return "%s_%s.txt" % (prefix, host_slug(host))


def bq_paths_filename(host: str) -> str:
    return wordlist_filename("bq_paths", host)


def coagula_httparchive_query(host: str, date: str, *, table: str = DEFAULT_TABLE,
                            client: str = DEFAULT_CLIENT, limit: int = 20000) -> str:
    """Build a query for distinct request URLs the host served on one date partition."""
    h = host.replace("'", "").strip().lower()
    d = date.replace("'", "").strip()
    cl = client.replace("'", "").strip()
    return (
        "SELECT DISTINCT url\n"
        "FROM `%s`\n"
        "WHERE date = '%s'\n"
        "  AND client = '%s'\n"
        "  AND (NET.HOST(url) = '%s' OR ENDS_WITH(NET.HOST(url), '.%s'))\n"
        "LIMIT %d" % (table, d, cl, h, h, int(limit))
    )


def within_cap(estimated_bytes: int, cap_bytes: int) -> bool:
    """True if a dry-run estimate is at or under the cap (so it is safe to run)."""
    try:
        return int(estimated_bytes) <= int(cap_bytes)
    except (TypeError, ValueError):
        return False


def billed_cap(cap_bytes: int, estimated_bytes: int) -> int:
    """maximum_bytes_billed: the greater of the configured cap and the estimate."""
    try:
        return max(int(cap_bytes), int(estimated_bytes))
    except (TypeError, ValueError):
        return int(cap_bytes)


def paths_from_rows(urls: List[str]) -> List[str]:
    """Reduce observed URLs to a de-duplicated, sorted list of path words."""
    out = set()
    for u in urls or []:
        try:
            path = urlsplit(u).path or ""
        except ValueError:
            continue
        path = path.split("?", 1)[0].split("#", 1)[0].strip()
        path = path.lstrip("/").strip()
        if path and path not in ("", "/") and not any(c.isspace() for c in path):
            out.add(path)
    return sorted(out)


# Live path (lazy BigQuery import; creds + library gated)
def _client(project: str):
    """Return a BigQuery client or None (library/creds missing)."""
    try:
        from google.cloud import bigquery  # type: ignore
    except Exception:  # noqa: BLE001
        return None
    try:
        return bigquery.Client(project=project) if project else bigquery.Client()
    except Exception:  # noqa: BLE001
        return None


def estimate_bytes(query: str, project: str = "", location: str = "US") -> Optional[int]:
    """Dry-run the query and return totalBytesProcessed, or None if unavailable."""
    client = _client(project)
    if client is None:
        return None
    try:
        from google.cloud import bigquery  # type: ignore
        cfg = bigquery.QueryJobConfig(dry_run=True, use_query_cache=False)
        job = client.query(query, job_config=cfg, location=location)
        return int(job.total_bytes_processed)
    except Exception as e:  # noqa: BLE001
        sys.stderr.write("[bigquery] dry-run failed: %s\n" % e)
        return None


def check_access(project: str = "", location: str = "US") -> bool:
    """Zero-byte connectivity and credential check; return True on success."""
    client = _client(project)
    if client is None:
        print("[bigquery] no client/creds (install google-cloud-bigquery + set up ADC); "
              "cannot check access")
        return False
    q = ("SELECT table_name FROM `httparchive.crawl.INFORMATION_SCHEMA.TABLES` "
         "WHERE table_name = 'requests'")
    try:
        rows = list(client.query(q, location=location).result())
    except Exception as e:  # noqa: BLE001
        print("[bigquery] access check FAILED: %s" % e)
        return False
    ok = any((r[0] == "requests") for r in rows)
    print("[bigquery] access OK: httparchive.crawl.requests reachable (0 bytes scanned)"
          if ok else "[bigquery] connected, but the requests table was not found")
    return ok


def _timed_confirm(msg: str, timeout: int) -> bool:
    """Ask y/N with a timeout; no answer, EOF or error declines."""
    import threading
    print("%s [y/N] (auto-decline in %ds): " % (msg, int(timeout)), end="", flush=True)
    result = {"v": False}

    def _read():
        try:
            result["v"] = sys.stdin.readline().strip().lower() in ("y", "yes")
        except Exception:  # noqa: BLE001
            result["v"] = False

    t = threading.Thread(target=_read, daemon=True)
    t.start()
    t.join(max(1, int(timeout)))
    if t.is_alive():
        print("\n[bigquery] no answer in %ds -> declined." % int(timeout))
        return False
    return result["v"]


def fetch_domain_paths(host: str, outdir, *, project: str = "", date: str = "",
                       cap_gb: float = 5.0, location: str = "US",
                       table: str = DEFAULT_TABLE, client: str = DEFAULT_CLIENT,
                       limit: int = 20000, dry_run_only: bool = False,
                       over_cap_policy: str = "decline",
                       prompt_timeout: int = 120) -> Optional[Path]:
    """Dry-run, cap-check, optionally run, and write bq_paths_<host>.txt."""
    outdir = Path(outdir)
    if not date:
        print("[bigquery] no date partition set; refusing an unpartitioned scan "
              "(would be huge). Set a concrete HTTPArchive date, e.g. 2024-06-01.")
        return None
    query = coagula_httparchive_query(host, date, table=table, client=client, limit=limit)
    est = estimate_bytes(query, project, location)
    if est is None:
        print("[bigquery] no BigQuery client/creds (or dry-run failed); skipping. "
              "Falling back to local wordlists.")
        return None
    cap = int(cap_gb * GiB)
    print("[bigquery] %s: dry-run estimate %.3f GiB (cap %.3f GiB, free tier 1 TiB/mo)"
          % (host, est / GiB, cap / GiB))
    if not within_cap(est, cap):
        from .tally import over_cap_decision
        attended = bool(getattr(sys.stdin, "isatty", lambda: False)())
        decision = over_cap_decision(
            over_cap_policy, attended=attended, prompt_timeout=prompt_timeout,
            confirm_fn=lambda t: _timed_confirm(
                "[bigquery] %s estimate %.3f GiB exceeds cap %.3f GiB; run anyway?"
                % (host, est / GiB, cap / GiB), t))
        if decision != "approve":
            print("[bigquery] over cap; policy=%s -> NOT running (no cost incurred); "
                  "held for approval." % over_cap_policy)
            return None
        print("[bigquery] over-cap APPROVED (policy=%s); proceeding." % over_cap_policy)
    if dry_run_only:
        print("[bigquery] dry-run-only: estimate shown, query not executed.")
        return None
    client_obj = _client(project)
    if client_obj is None:
        return None
    try:
        from google.cloud import bigquery  # type: ignore
        job_config = bigquery.QueryJobConfig(maximum_bytes_billed=billed_cap(cap, est))
        rows = [r[0] for r in client_obj.query(
            query, job_config=job_config, location=location).result()]
    except Exception as e:  # noqa: BLE001
        print("[bigquery] query failed (or blocked by maximum_bytes_billed): %s" % e)
        return None
    paths = paths_from_rows(rows)
    out_path = outdir / bq_paths_filename(host)
    try:
        out_path.write_text("\n".join(paths) + ("\n" if paths else ""), encoding="utf-8")
    except OSError:
        return None
    print("[bigquery] %s: %d observed path(s) -> %s" % (host, len(paths), out_path.name))
    return out_path


def ignite(argv=None):
    import argparse
    ap = argparse.ArgumentParser(
        description="Surgical off-target wordlist from HTTPArchive on BigQuery "
                    "(authorized use; dry-run cost-guarded).")
    ap.add_argument("host", nargs="?", default="", help="Client host/domain, e.g. full-lab.com")
    ap.add_argument("-o", "--outdir", default=".", help="Where to write bq_paths_<host>.txt")
    ap.add_argument("--project", default="", help="GCP project id (else ADC default).")
    ap.add_argument("--date", default="", help="HTTPArchive date partition, e.g. 2024-06-01.")
    ap.add_argument("--cap-gb", type=float, default=5.0, help="Refuse if the dry-run "
                    "estimate exceeds this many GiB (default 5).")
    ap.add_argument("--table", default=DEFAULT_TABLE)
    ap.add_argument("--client", default=DEFAULT_CLIENT, choices=["desktop", "mobile"])
    ap.add_argument("--limit", type=int, default=20000)
    ap.add_argument("--dry-run-only", action="store_true",
                    help="Only print the byte estimate; never execute (zero cost).")
    ap.add_argument("--over-cap", default="decline",
                    choices=["decline", "approve", "prompt"],
                    help="What to do if the estimate exceeds --cap-gb: decline "
                         "(default, never spend over), approve (spend anyway), or "
                         "prompt (ask, timing out to declined).")
    ap.add_argument("--check", action="store_true",
                    help="Zero-byte connectivity/credential check (no query cost), then exit.")
    args = ap.parse_args(argv)
    if args.check:
        return 0 if check_access(args.project) else 1
    if not args.host:
        ap.error("host is required (unless using --check)")
    fetch_domain_paths(args.host, args.outdir, project=args.project, date=args.date,
                       cap_gb=args.cap_gb, table=args.table, client=args.client,
                       limit=args.limit, dry_run_only=args.dry_run_only,
                       over_cap_policy=args.over_cap)
    return 0


if __name__ == "__main__":
    raise SystemExit(ignite())
