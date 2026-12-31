"""Live campaign dashboard."""
from __future__ import annotations

import json
import time
from pathlib import Path

def _stage_order() -> list[str]:
    try:
        from . import vigil as preflight
        return list(preflight.PHASE1_TOOLS) + list(preflight.PHASE2_TOOLS)
    except Exception:
        return []

def _enabled_stages(cfg, order: list[str]) -> list[str]:
    """The stages that will actually run for this client."""
    if cfg is None:
        return list(order)
    enabled = [t for t in order if getattr(cfg, f"run_{t}", True)]
    return enabled or list(order)

def _read_state(client_dir: Path) -> dict:
    f = client_dir / "recon_state.json"
    try:
        d = json.loads(f.read_text())
        if isinstance(d, dict):
            d.setdefault("done", {})
            d.setdefault("completed", False)
            return d
    except (ValueError, OSError):
        pass
    return {"done": {}, "completed": False}

def _read_phase0(client_dir: Path) -> dict:
    """Phase-0 live progress from phase0_state.json, or empty dict."""
    f = client_dir / "phase0_state.json"
    try:
        d = json.loads(f.read_text())
        if isinstance(d, dict):
            return d
    except (ValueError, OSError):
        pass
    return {}

def _read_hearthbeat(client_dir: Path) -> dict:
    """Parse the child's hearthbeat.log for elapsed time and the last tool."""
    f = client_dir / "hearthbeat.log"
    out = {"elapsed": None, "last_tool": None}
    try:
        lines = f.read_text().splitlines()
    except OSError:
        return out
    for line in reversed(lines):
        if "into run" not in line:
            continue
        try:
            seg = line.split("+", 1)[1]
            out["elapsed"] = seg.split(" into run", 1)[0].strip()
        except (IndexError, ValueError):
            pass
        if "|" in line and " took " in line:
            try:
                tail = line.split("|", 1)[1].strip()
                out["last_tool"] = tail.split(" took ", 1)[0].strip()
            except (IndexError, ValueError):
                pass
        break
    return out

def _done_count(state: dict, enabled: list[str]) -> int:
    """How many enabled stages are done, across all domains for this client."""
    done_tools: set[str] = set()
    for _domain, tools in (state.get("done") or {}).items():
        for t in tools:
            done_tools.add(t)
    return sum(1 for t in enabled if t in done_tools)

def _current_stage(state: dict, enabled: list[str]) -> str:
    """The first enabled stage not yet done, or 'done'."""
    done_tools: set[str] = set()
    for _domain, tools in (state.get("done") or {}).items():
        done_tools.update(tools)
    for t in enabled:
        if t not in done_tools:
            return t
    return "done"

def _bar(done: int, total: int, width: int = 18) -> str:
    if total <= 0:
        return "░" * width
    filled = int(round(width * done / total))
    filled = max(0, min(width, filled))
    return "█" * filled + "░" * (width - filled)

def _fmt_elapsed(seconds: float) -> str:
    s = int(seconds)
    h, rem = divmod(s, 3600)
    m, sec = divmod(rem, 60)
    return f"{h:02d}:{m:02d}:{sec:02d}"

def _fmt_since(seconds: float) -> str:
    """Compact per-client age, like 38m or 1h05m."""
    m = int(seconds // 60)
    if m < 60:
        return f"{m}m"
    h, mm = divmod(m, 60)
    return f"{h}h{mm:02d}m"

class CampaignDashboard:
    """Poll-and-redraw campaign dashboard."""

    def __init__(self, results_root: Path, clients: list[str],
                 configs: dict | None = None):
        self.results_root = Path(results_root)
        self.clients = list(clients)
        self.configs = configs or {}
        self.started = time.time()
        self._start_per_client: dict[str, float] = {}
        self._order = _stage_order()
        self._last_line_count = 0

    def _client_dir(self, client: str) -> Path:
        return self.results_root / client

    def _lines(self) -> list[str]:
        running = sum(1 for c in self.clients
                      if not _read_state(self._client_dir(c)).get("completed"))
        head = (f"NIGREDO CAMPAIGN, {running} client(s) running"
                f"{'':>8}elapsed {_fmt_elapsed(time.time() - self.started)}")
        out = [head, ""]
        namew = max((len(c) for c in self.clients), default=8) + 2
        now = time.time()
        for c in self.clients:
            cdir = self._client_dir(c)
            state = _read_state(cdir)
            hb = _read_hearthbeat(cdir)
            enabled = _enabled_stages(self.configs.get(c), self._order)
            total = len(enabled)
            done = _done_count(state, enabled)
            completed = bool(state.get("completed")) or (total and done >= total)
            self._start_per_client.setdefault(c, now)
            age = hb["elapsed"] or _fmt_since(now - self._start_per_client[c])
            p0 = _read_phase0(cdir)
            recon_started = bool(state.get("done"))
            if (p0 and not p0.get("completed") and not recon_started
                    and not completed):
                pidx = int(p0.get("step_index", 0) or 0)
                ptot = int(p0.get("total") or len(_stage_order()) or 11)
                cur = p0.get("current") or "starting"
                out.append(f"  {c:<{namew}}[{_bar(pidx, ptot)}] {pidx:>3}/{ptot:<3} "
                           f"{('scan·' + cur):<14} {('+' + age):>6}")
                continue
            if completed:
                stage = "done"
                bar = _bar(total, total)
                done = total
                out.append(f"  {c:<{namew}}[{bar}] {done:>3}/{total:<3} "
                           f"{stage:<14} {age:>6}")
            else:
                stage = _current_stage(state, enabled)
                bar = _bar(done, total)
                out.append(f"  {c:<{namew}}[{bar}] {done:>3}/{total:<3} "
                           f"{stage:<14} {('+'+age):>6}")
        out.append("")
        out.append("  live logs → results/<client>/campaign_run.log"
                   "      [q] quit")
        return out

    def render_once(self, clear: bool = True) -> None:
        import sys
        lines = self._lines()
        out = sys.stdout
        if clear and out.isatty() and getattr(self, "_last_line_count", 0):
            out.write(f"\033[{self._last_line_count}A")
        if out.isatty():
            for ln in lines:
                out.write("\033[2K" + ln + "\n")
            self._last_line_count = len(lines)
        else:
            out.write("\n".join(lines) + "\n")
        out.flush()

    def run_until(self, is_done, interval: float = 2.0) -> None:
        """Redraw every `interval` seconds until is_done() is True."""
        import sys
        import select

        tty = sys.stdin.isatty()
        try:
            while not is_done():
                self.render_once()
                if tty:
                    r, _, _ = select.select([sys.stdin], [], [], interval)
                    if r:
                        line = sys.stdin.readline().strip().lower()
                        if line == "q":
                            print("\n[dashboard] detached, run continues in the "
                                  "background. `campaign status` to check in.")
                            return
                else:
                    time.sleep(interval)
            self.render_once()
        except KeyboardInterrupt:
            print("\n[dashboard] detached, run continues in the background.")
