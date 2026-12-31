# nigredo, a two-engine recon and active-scan orchestrator for authorized
# penetration testing.
# Copyright (C) 2026 Fulcanelli Rosetta
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, either version 3 of the License, or (at your option) any
# later version. It is distributed WITHOUT ANY WARRANTY; see the GNU AGPL for
# details <https://www.gnu.org/licenses/>.
"""run_summary: a compact machine-readable digest of one Nigredo run."""
from __future__ import annotations

import glob
import json
from pathlib import Path

_TEXT_EXT = (".txt", ".csv", ".jsonl", ".json")


def _lines(p: Path) -> int:
    try:
        return sum(1 for ln in Path(p).read_text(errors="replace").splitlines() if ln.strip())
    except OSError:
        return 0


def _completed(outdir: Path) -> bool:
    """True if a resume-state file marks the run completed."""
    if (outdir / ".campaign_complete").exists():
        return True
    for name in ("recon_state.json", ".state.json", "state.json", ".nigredo_state.json"):
        p = outdir / name
        try:
            if p.is_file() and bool(json.loads(p.read_text()).get("completed")):
                return True
        except (OSError, ValueError):
            continue
    return False


def coagula_run_summary(outdir) -> dict:
    """Assemble the digest dict from what is on disk."""
    from . import stage_registry, codex as workbook
    outdir = Path(outdir)
    stages: dict = {}
    for st in stage_registry.all_stages():
        try:
            files = [f for f in workbook.tool_output_files(outdir, st.key)
                     if f.suffix.lower() in _TEXT_EXT]
        except Exception:  # noqa: BLE001
            files = []
        if not files:
            continue
        stages[st.key] = {
            "engine": st.engine,
            "label": st.label,
            "files": sorted(f.name for f in files),
            "lines": sum(_lines(f) for f in files),
        }
    artifacts: dict = {}
    for name in ("scan_summary.xlsx", "final_report.xlsx",
                 "final_report.partial.xlsx", "commands.log", "results.json",
                 ".api_credits.json"):
        p = outdir / name
        if p.is_file():
            artifacts[name] = str(p)
    errlogs = sorted({Path(e).name for e in
                      glob.glob(str(outdir / "*error*log*"))
                      + glob.glob(str(outdir / "*_errors.txt"))})
    held = []
    try:
        led = json.loads((outdir / ".api_credits.json").read_text())
        for e in led.get("entries", []):
            note = str(e.get("note", ""))
            if "over-cap decline" in note or "held" in note.lower():
                held.append({"tool": e.get("tool", ""), "note": note})
    except (OSError, ValueError):
        pass
    return {
        "client": outdir.name,
        "completed": _completed(outdir),
        "stages": stages,
        "stage_count": len(stages),
        "artifacts": artifacts,
        "error_logs": list(errlogs),
        "has_errors": bool(errlogs),
        "held_for_approval": held,
    }


def fix_run_summary(outdir) -> "Path | None":
    """Write outdir/run_summary.json. Returns the path, or None on error."""
    outdir = Path(outdir)
    try:
        p = outdir / "run_summary.json"
        p.write_text(json.dumps(coagula_run_summary(outdir), indent=2), encoding="utf-8")
        return p
    except OSError:
        return None
