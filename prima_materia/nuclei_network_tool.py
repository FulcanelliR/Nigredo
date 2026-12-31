# nigredo, a two-engine recon and active-scan orchestrator for authorized
# penetration testing.
# Copyright (C) 2026 Fulcanelli Rosetta
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, either version 3 of the License, or (at your option) any
# later version. It is distributed WITHOUT ANY WARRANTY; see the GNU AGPL for
# details <https://www.gnu.org/licenses/>.
"""nuclei network pass: run tcp and javascript service templates against auth_surface services."""
from __future__ import annotations

import glob
import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import List, Optional, Tuple

# Protocol types for the auth_surface pass.
_NUCLEI_TYPES = "tcp,javascript"


def solve_nuclei_jsonl(text: str) -> List[dict]:
    """Parse nuclei -jsonl output lines into finding rows (tolerant of schema)."""
    rows: List[dict] = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = obj.get("info", {}) if isinstance(obj.get("info"), dict) else {}
        rows.append({
            "template_id": obj.get("template-id") or obj.get("templateID") or "",
            "name": info.get("name", ""),
            "severity": info.get("severity", ""),
            "type": obj.get("type", ""),
            "host": obj.get("host", ""),
            "matched_at": obj.get("matched-at") or obj.get("matched_at") or "",
        })
    return rows


# Flooding signals in nuclei stderr.
_FLOOD_RE = re.compile(
    r"connection (refused|reset)|i/?o timeout|context deadline|"
    r"too many open files|dial tcp|no route to host", re.I)


def _nuclei_run_once(cmd, out_file):
    """One nuclei invocation. Returns (returncode, stderr, n_findings)."""
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                              timeout=3600)
    except (OSError, subprocess.SubprocessError) as e:
        return None, str(e), 0
    n = 0
    if out_file.is_file():
        n = sum(1 for ln in out_file.read_text(errors="replace").splitlines() if ln.strip())
    return proc.returncode, (proc.stderr or ""), n


def run_nuclei_network(tc, auth_endpoints: List[Tuple[str, int, str]], outdir,
                       command_log=None, assume_yes: bool = False,
                       dry_run: bool = False) -> Optional[Path]:
    """Run nuclei -type tcp,javascript against the auth_surface host:port list."""
    outdir = Path(outdir)
    nuclei_bin = getattr(tc, "nuclei_bin", "") or "nuclei"
    eps = [(h, int(p)) for (h, p, _svc) in auth_endpoints if h and p]
    eps = sorted(set(eps))

    msg = "[nuclei_network] %d auth_surface endpoint(s) via %s -type %s" % (
        len(eps), nuclei_bin, _NUCLEI_TYPES)
    print(msg)
    if command_log is not None:
        try:
            command_log.write("nuclei_network: %s\n" % msg)
        except Exception:  # noqa: BLE001
            pass
    if not eps:
        print("[nuclei_network] no auth_surface services classified; nothing to do")
        return None
    if shutil.which(nuclei_bin) is None:
        print("[nuclei_network] nuclei not on PATH; skipping network pass")
        return None

    targets_file = outdir / "nuclei_network_targets.txt"
    targets_file.write_text("\n".join("%s:%d" % (h, p) for h, p in eps) + "\n",
                            encoding="utf-8")
    out_file = outdir / "nuclei_network_findings.jsonl"
    if dry_run:
        print("[nuclei_network] dry-run: would run nuclei -type %s on %d endpoint(s)"
              % (_NUCLEI_TYPES, len(eps)))
        return None

    start_rl = int(getattr(tc, "nuclei_network_rate_limit", 50) or 50)
    floor_rl = int(getattr(tc, "nuclei_network_rate_floor", 10) or 10)
    rl, last_rc, last_err, n = start_rl, 0, "", 0
    for attempt in range(1, 4):
        cmd = [nuclei_bin, "-type", _NUCLEI_TYPES, "-l", str(targets_file),
               "-jsonl", "-silent", "-o", str(out_file),
               "-rl", str(rl), "-timeout", "10", "-retries", "1"]
        if command_log is not None:
            try:
                command_log.write("nuclei_network: %s\n" % " ".join(cmd))
            except Exception:  # noqa: BLE001
                pass
        last_rc, last_err, n = _nuclei_run_once(cmd, out_file)
        if last_rc is None:
            print("[nuclei_network] nuclei run failed: %s" % last_err)
            return None
        flooded = bool(_FLOOD_RE.search(last_err or ""))
        print("[nuclei_network] attempt %d at -rl %d: %d finding(s)%s"
              % (attempt, rl, n, " (flood/error signal)" if flooded else ""))
        if not flooded or rl <= floor_rl:
            break
        rl = max(floor_rl, rl // 2)
        print("[nuclei_network] backing off to -rl %d and retrying" % rl)
    if last_rc != 0:
        tail = (last_err or "").strip().splitlines()
        print("[nuclei_network] WARNING nuclei exited %d: %s"
              % (last_rc, tail[-1] if tail else "no stderr"))
    print("[nuclei_network] done: %d finding(s) at -rl %d -> %s" % (n, rl, out_file.name))
    return out_file


def nuclei_network_findings(outdir: Path) -> List[dict]:
    """Rows for the report sheet, from nuclei_network_findings.jsonl."""
    outdir = Path(outdir)
    rows: List[dict] = []
    for jf in sorted(glob.glob(str(outdir / "nuclei_network_findings.jsonl"))):
        try:
            rows.extend(solve_nuclei_jsonl(Path(jf).read_text(errors="replace")))
        except OSError:
            continue
    return rows
