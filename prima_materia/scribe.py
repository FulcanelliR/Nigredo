"""Audit helpers for recording each tool's actions, targets, and completion."""
from __future__ import annotations

import time
from pathlib import Path

def log_action(command_log: Path, tool: str, action: str) -> None:
    """Append one line to the unified commands.log describing what a tool did."""
    try:
        ts = time.strftime("%Y-%m-%dT%H:%M:%S")
        with open(command_log, "a") as f:
            f.write(f"[{ts}] [{tool}] {action}\n")
    except OSError:
        pass

def append_error(outdir: Path, tool: str, detail: str,
                 exit_code=None, completed: bool = False) -> Path | None:
    """Append a structured error record to <tool>_errors.txt."""
    try:
        safe = _safe(tool)
        p = Path(outdir) / f"{safe}_errors.txt"
        ts = time.strftime("%Y-%m-%dT%H:%M:%S")
        status = ("completed-with-error" if completed else "did-not-complete")
        ec = "" if exit_code is None else f" exit={exit_code}"
        with open(p, "a") as f:
            f.write(f"{'-' * 60}\n")
            f.write(f"[{ts}] [{tool}] status={status}{ec}\n")
            f.write(f"{detail.rstrip()}\n")
        _furnace_alert(tool, detail)
        return p
    except OSError:
        return None

_FURNACE_TRIGGERS = (
    ("failed to write", "failed to write"),
    ("failed to save", "failed to save"),
    ("failed to connect", "failed to connect"),
    ("permission denied", "failed to write (permission denied)"),
    ("connection refused", "failed to connect (connection refused)"),
    ("connection reset", "failed to connect (connection reset)"),
    ("no such file", "failed to write (no such file/dir)"),
    ("disk quota", "failed to write (disk full)"),
    ("no space left", "failed to write (disk full)"),
    ("timed out", "failed to connect (timed out)"),
    ("could not write", "failed to write"),
    ("cannot write", "failed to write"),
)

def _furnace_alert(tool: str, detail: str) -> None:
    """Loud terminal alert for basic write/save/connect failures."""
    low = (detail or "").lower()
    reason = ""
    for needle, label in _FURNACE_TRIGGERS:
        if needle in low:
            reason = label
            break
    if not reason:
        return
    try:
        print("\n" + "=" * 60)
        print(f"  \U0001f525 The fire sparks inside the furnace - Error - "
              f"{reason} [{tool}]")
        print("=" * 60 + "\n", flush=True)
    except Exception:  # noqa: BLE001
        pass

def seal_targets(outdir: Path, tool: str, targets) -> Path | None:
    """Write the exact target list a tool ran against to <tool>_targets.txt."""
    if targets is None:
        return None
    if isinstance(targets, (str, bytes)):
        items = [targets if isinstance(targets, str) else targets.decode("utf-8", "replace")]
    else:
        items = [str(t).strip() for t in targets if str(t).strip()]
    if not items:
        return None
    safe = _safe(tool)
    p = Path(outdir) / f"{safe}_targets.txt"
    try:
        existing = p.read_text().splitlines() if p.exists() else []
        merged = list(dict.fromkeys([*existing, *items]))
        p.write_text("\n".join(merged) + "\n")
        return p
    except OSError:
        return None

def record_targeting(outdir: Path, tool: str, host: str, wordlists,
                     extensions: str = "", highvalue: bool = False,
                     note: str = "") -> None:
    """Append one PLAN line to targeting.log and print it, per host."""
    try:
        import os
        if isinstance(wordlists, (str, bytes)):
            wl_items = [wordlists if isinstance(wordlists, str)
                        else wordlists.decode("utf-8", "replace")]
        elif wordlists:
            wl_items = [str(w) for w in wordlists if w]
        else:
            wl_items = []
        wl = ",".join(os.path.basename(w) for w in wl_items) or "(none)"
        ext = extensions or "none"
        hv = "yes" if highvalue else "no"
        ts = time.strftime("%Y-%m-%dT%H:%M:%S")
        tail = f"  {note}" if note else ""
        with open(Path(outdir) / "targeting.log", "a") as f:
            f.write(f"[{ts}] PLAN  {tool:<11} {host}  wl={wl}  ext={ext}  "
                    f"highvalue={hv}{tail}\n")
        print(f"  [plan] {tool} {host}  wl={wl}  ext={ext}  highvalue={hv}{tail}",
              flush=True)
    except Exception:  # noqa: BLE001
        pass

def record_outcome(outdir: Path, tool: str, host: str, outcome: str) -> None:
    """Append one DONE line to targeting.log and print it, per host."""
    try:
        ts = time.strftime("%Y-%m-%dT%H:%M:%S")
        with open(Path(outdir) / "targeting.log", "a") as f:
            f.write(f"[{ts}] DONE  {tool:<11} {host}  {outcome}\n")
        print(f"  [done] {tool} {host}  {outcome}", flush=True)
    except Exception:  # noqa: BLE001
        pass

def mark_complete(outdir: Path, tool: str, domain: str = "") -> Path | None:
    """Drop a completion marker (<tool>[_<domain>].done) once a tool finishes."""
    safe = _safe(tool)
    name = f"{safe}_{_safe(domain)}.done" if domain else f"{safe}.done"
    p = Path(outdir) / name
    try:
        p.write_text(time.strftime("%Y-%m-%dT%H:%M:%S") + "\n")
        return p
    except OSError:
        return None

def is_complete(outdir: Path, tool: str, domain: str = "") -> bool:
    """True if a completion marker exists for this tool (+domain)."""
    safe = _safe(tool)
    name = f"{safe}_{_safe(domain)}.done" if domain else f"{safe}.done"
    return (Path(outdir) / name).is_file()

def output_nonempty(path: Path) -> bool:
    """True if an output file exists and has real content."""
    try:
        p = Path(path)
        return p.is_file() and p.stat().st_size > 0
    except OSError:
        return False

def _safe(name: str) -> str:
    """Filesystem-safe token from a tool/domain name."""
    return "".join(c if (c.isalnum() or c in "-._") else "_" for c in str(name))
