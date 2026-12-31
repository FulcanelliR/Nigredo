"""Resource telemetry and subprocess-tree cleanup."""
from __future__ import annotations

import os
import signal
import time
from pathlib import Path

try:
    import psutil  # type: ignore
    _HAVE_PSUTIL = True
except ImportError:
    psutil = None  # type: ignore
    _HAVE_PSUTIL = False

def snapshot() -> dict:
    """Return a small dict of current resource stats."""
    data = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S")}
    if _HAVE_PSUTIL:
        try:
            vm = psutil.virtual_memory()
            data["cpu_pct"] = psutil.cpu_percent(interval=0.2)
            data["ram_used_gb"] = round(vm.used / 1e9, 2)
            data["ram_pct"] = vm.percent
            me = psutil.Process()
            kids = me.children(recursive=True)
            data["child_procs"] = len(kids)
            rss = me.memory_info().rss + sum(_safe_rss(c) for c in kids)
            data["tree_rss_gb"] = round(rss / 1e9, 2)
        except Exception:  # noqa: BLE001
            pass
    else:
        try:
            data["loadavg"] = os.getloadavg()[0]
        except (OSError, AttributeError):
            pass
        try:
            import resource as _r
            data["self_maxrss_gb"] = round(
                _r.getrusage(_r.RUSAGE_SELF).ru_maxrss / 1e6, 2)
        except Exception:  # noqa: BLE001
            pass
        data["psutil"] = "absent (limited stats)"
    return data

def log_snapshot(outdir: Path, label: str) -> None:
    """Append a labelled resource snapshot to resource_log.txt. Never raises."""
    try:
        snap = snapshot()
        line = f"[{snap.get('ts','')}] [{label}] " + " ".join(
            f"{k}={v}" for k, v in snap.items() if k != "ts")
        p = Path(outdir) / "resource_log.txt"
        with open(p, "a") as f:
            f.write(line + "\n")
    except Exception:  # noqa: BLE001
        pass

def _safe_rss(proc) -> int:
    try:
        return proc.memory_info().rss
    except Exception:  # noqa: BLE001
        return 0

def kill_tree(proc, timeout: float = 5.0) -> None:
    """Terminate a subprocess.Popen and all its descendants."""
    if proc is None:
        return
    kill_pid_tree(getattr(proc, "pid", None), timeout)

def kill_pid_tree(pid, timeout: float = 5.0) -> None:
    """Terminate a PID and all its descendants."""
    if not pid or pid <= 0:
        return

    if _HAVE_PSUTIL:
        try:
            parent = psutil.Process(pid)
        except Exception:  # noqa: BLE001 (already gone)
            return
        try:
            procs = parent.children(recursive=True)
        except Exception:  # noqa: BLE001
            procs = []
        procs.append(parent)
        for p in procs:
            try:
                p.terminate()
            except Exception:  # noqa: BLE001
                pass
        gone, alive = _wait_procs(procs, timeout)
        for p in alive:
            try:
                p.kill()
            except Exception:  # noqa: BLE001
                pass
        return

    try:
        pgid = os.getpgid(pid)
        os.killpg(pgid, signal.SIGTERM)
        time.sleep(min(timeout, 3.0))
        try:
            os.killpg(pgid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    except (ProcessLookupError, PermissionError, OSError):
        try:
            os.kill(pid, signal.SIGTERM)
            time.sleep(1.0)
            os.kill(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            pass

def _wait_procs(procs, timeout):
    if _HAVE_PSUTIL:
        try:
            return psutil.wait_procs(procs, timeout=timeout)
        except Exception:  # noqa: BLE001
            return [], procs
    return [], procs

def popen_kwargs() -> dict:
    """subprocess.Popen kwargs so the child leads its own session/group."""
    if os.name == "posix":
        return {"start_new_session": True}
    return {}
