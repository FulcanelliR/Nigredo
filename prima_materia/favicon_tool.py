# nigredo, a two-engine recon and active-scan orchestrator for authorized
# penetration testing.
# Copyright (C) 2026 Fulcanelli Rosetta
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, either version 3 of the License, or (at your option) any
# later version. It is distributed WITHOUT ANY WARRANTY; see the GNU AGPL for
# details <https://www.gnu.org/licenses/>.
"""Record each in-scope host's favicon hash and the Shodan pivot query."""
from __future__ import annotations

import glob
import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import List, Optional


def _extract_hash(obj: dict) -> str:
    """The mmh3 favicon hash from an httpx JSON record, tolerant of key name."""
    for k, v in obj.items():
        if "favicon" in k.lower():
            s = str(v).strip()
            if re.fullmatch(r"-?\d+", s):          # signed mmh3 int
                return s
    return ""


def run_favicon(tc, web_pool_file, outdir, command_log=None,
                assume_yes: bool = False, dry_run: bool = False) -> Optional[Path]:
    """Run httpx -favicon over the in-scope pool and record hashes and pivot queries."""
    outdir = Path(outdir)
    web_pool_file = Path(web_pool_file)
    httpx_bin = getattr(tc, "httpx_bin", "") or "httpx"
    if shutil.which(httpx_bin) is None:
        print("[favicon] httpx not on PATH; skipping favicon pivot")
        return None
    if dry_run:
        print("[favicon] dry-run: would run httpx -favicon over the url pool")
        return None

    cmd = [httpx_bin, "-l", str(web_pool_file), "-favicon", "-json", "-silent", "-nc"]
    proxy = getattr(tc, "forward_proxy", "") or ""
    if proxy:
        cmd += ["-http-proxy", proxy]
    if command_log is not None:
        try:
            command_log.write("favicon: %s\n" % " ".join(cmd))
        except Exception:  # noqa: BLE001
            pass
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              errors="replace", timeout=1800)
    except (OSError, subprocess.SubprocessError) as e:
        print("[favicon] httpx run failed: %s" % e)
        return None

    out_path = outdir / "favicon_hashes.jsonl"
    seen, n = set(), 0
    with open(out_path, "w", encoding="utf-8") as fh:
        for line in (proc.stdout or "").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            fh_hash = _extract_hash(obj)
            if not fh_hash:
                continue
            url = obj.get("url") or obj.get("input") or ""
            key = (url, fh_hash)
            if key in seen:
                continue
            seen.add(key)
            rec = {"url": url, "favicon_hash": fh_hash,
                   "shodan_query": "http.favicon.hash:%s" % fh_hash}
            fh.write(json.dumps(rec, sort_keys=True) + "\n")
            n += 1
    print("[favicon] recorded %d favicon hash(es) -> %s" % (n, out_path.name))
    return out_path


def favicon_findings(outdir: Path) -> List[dict]:
    """Rows for the report sheet, from favicon_hashes.jsonl (stdlib)."""
    outdir = Path(outdir)
    rows: List[dict] = []
    for jf in sorted(glob.glob(str(outdir / "favicon_*.jsonl"))):
        try:
            lines = Path(jf).read_text(errors="replace").splitlines()
        except OSError:
            continue
        for line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            rows.append({"url": rec.get("url", ""),
                         "favicon_hash": rec.get("favicon_hash", ""),
                         "shodan_query": rec.get("shodan_query", "")})
    return rows
