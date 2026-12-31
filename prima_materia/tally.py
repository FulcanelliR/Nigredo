"""Shared API credit tracking and optional caps for paid-API tools."""
from __future__ import annotations

import contextlib
import json
import os
import sys
from dataclasses import dataclass, asdict
from pathlib import Path

@dataclass
class CreditEntry:
    tool: str
    credits: float
    kind: str
    note: str = ""

class BudgetExceeded(Exception):
    """Raised when a tool's optional credit cap is reached, caller stops."""


def _timed_confirm(timeout: int = 120, msg: str = "Approve this over-cap API spend?") -> bool:
    """Ask y/N with a timeout; no answer, EOF or error declines."""
    import select
    print("%s [y/N] (auto-decline in %ds): " % (msg, int(timeout)), end="", flush=True)
    try:
        fd = sys.stdin.fileno()
    except (AttributeError, ValueError, OSError):
        print("\n[credits] stdin not selectable -> declined.")
        return False
    try:
        ready, _, _ = select.select([fd], [], [], max(1, int(timeout)))
    except (OSError, ValueError):
        print("\n[credits] stdin not selectable -> declined.")
        return False
    if not ready:
        print("\n[credits] no answer in %ds -> declined." % int(timeout))
        return False
    try:
        line = sys.stdin.readline()
    except Exception:  # noqa: BLE001
        return False
    if line == "":
        return False
    return line.strip().lower() in ("y", "yes")


class CreditLedger:
    """Tracks credit spend across the run and enforces optional per-tool caps."""

    def __init__(self, outdir: Path, caps: dict | None = None, *,
                 policy: str = "decline", prompt_timeout: int = 120,
                 attended: "bool | None" = None, confirm_fn=None):
        self.outdir = Path(outdir)
        self.path = self.outdir / ".api_credits.json"
        self.caps = caps or {}
        self.policy = policy or "decline"
        self.prompt_timeout = int(prompt_timeout)
        if attended is None:
            _tty = lambda s: bool(getattr(s, "isatty", lambda: False)())
            attended = _tty(sys.stdin) and _tty(sys.stdout)
        self.attended = attended
        self.confirm_fn = confirm_fn or _timed_confirm
        self.entries: list[CreditEntry] = []
        _sp = os.environ.get("NIGREDO_SHARED_LEDGER")
        self._shared_path: Path | None = Path(_sp) if _sp else None
        self._load()

    def _load(self) -> None:
        if self.path.is_file():
            try:
                data = json.loads(self.path.read_text())
                self.entries = [CreditEntry(**e) for e in data.get("entries", [])]
            except (ValueError, TypeError):
                self.entries = []

    def _save(self) -> None:
        try:
            self.path.write_text(json.dumps(
                {"entries": [asdict(e) for e in self.entries]}, indent=2))
        except OSError:
            pass

    @contextlib.contextmanager
    def _shared_lock(self):
        """Exclusive lock around the shared counter's read-modify-write."""
        if self._shared_path is None:
            yield
            return
        try:
            import fcntl
        except ImportError:
            yield
            return
        self._shared_path.parent.mkdir(parents=True, exist_ok=True)
        lockf = self._shared_path.with_name(self._shared_path.name + ".lock")
        with open(lockf, "w") as fh:
            fcntl.flock(fh, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fh, fcntl.LOCK_UN)

    def _shared_read(self) -> dict:
        try:
            return json.loads(self._shared_path.read_text())
        except (OSError, ValueError):
            return {}

    def _shared_write(self, totals: dict) -> None:
        try:
            self._shared_path.write_text(json.dumps(totals, indent=2))
        except OSError:
            pass

    def spent(self, tool: str | None = None) -> float:
        if tool is None:
            return sum(e.credits for e in self.entries)
        return sum(e.credits for e in self.entries if e.tool == tool)

    def would_exceed(self, tool: str, credits: float) -> bool:
        """Would spending `credits` more on `tool` cross its cap."""
        cap = self.caps.get(tool)
        if cap is None:
            return False
        base = (self._shared_read().get(tool, 0.0)
                if self._shared_path is not None else self.spent(tool))
        return (base + credits) > cap

    def record(self, tool: str, credits: float, kind: str = "estimated",
               note: str = "") -> None:
        """Record a spend that already happened and print it."""
        self.entries.append(CreditEntry(tool, float(credits), kind, note))
        self._save()
        if self._shared_path is not None:
            with self._shared_lock():
                totals = self._shared_read()
                totals[tool] = totals.get(tool, 0.0) + float(credits)
                self._shared_write(totals)
        cap = self.caps.get(tool)
        total = (self._shared_read().get(tool, 0.0)
                 if self._shared_path is not None else self.spent(tool))
        tag = "reported" if kind == "reported" else "~estimated"
        capnote = f" (cap {cap})" if cap is not None else ""
        over = cap is not None and total > cap
        print(f"[credits] {tool}: {credits:g} ({tag}){capnote} · "
              f"tool total {self.spent(tool):g}" + ("  [OVER CAP - recorded]" if over else ""))
        if over:
            raise BudgetExceeded(
                f"{tool} credit cap reached (total {total:g} > {cap} cap), stopping {tool}")

    def gate(self, tool: str, credits: float) -> bool:
        """Decide before a spend whether to proceed, using this ledger's policy."""
        return budget_gate(self, tool, credits, self.policy,
                           attended=self.attended, prompt_timeout=self.prompt_timeout,
                           confirm_fn=self.confirm_fn)

    def summary_rows(self) -> list[list]:
        """Rows for the report's API Credits sheet."""
        by_tool: dict[str, dict] = {}
        for e in self.entries:
            d = by_tool.setdefault(e.tool, {"reported": 0.0, "estimated": 0.0})
            d[e.kind if e.kind in ("reported", "estimated") else "estimated"] += e.credits
        rows = []
        for tool, d in sorted(by_tool.items()):
            total = d["reported"] + d["estimated"]
            kind = ("reported" if d["estimated"] == 0 else
                    "estimated" if d["reported"] == 0 else "mixed")
            rows.append([tool, f"{total:g}", kind])
        if rows:
            rows.append(["TOTAL", f"{self.spent():g}", ""])
        return rows

    def print_total(self) -> None:
        if not self.entries:
            return
        print(f"\n[credits] === API credit spend this run ===")
        for row in self.summary_rows():
            print(f"[credits]   {row[0]:12} {row[1]:>8} credits ({row[2]})")


# Over-cap approval policy
OVER_CAP_POLICIES = ("decline", "approve", "prompt")
DEFAULT_OVER_CAP_POLICY = "decline"


def over_cap_decision(policy: str, *, attended: bool = False,
                      prompt_timeout: int = 120, confirm_fn=None) -> str:
    """Decide what to do when a spend would exceed a cap; return "approve" or "decline"."""
    p = (policy or DEFAULT_OVER_CAP_POLICY).strip().lower()
    if p == "approve":
        return "approve"
    if p == "prompt" and attended and confirm_fn is not None:
        try:
            return "approve" if confirm_fn(prompt_timeout) else "decline"
        except Exception:  # noqa: BLE001
            return "decline"
    return "decline"


def budget_gate(ledger: "CreditLedger", tool: str, credits: float,
                policy: str = DEFAULT_OVER_CAP_POLICY, *, attended: bool = False,
                prompt_timeout: int = 120, confirm_fn=None) -> bool:
    """Gate one paid spend; return True to proceed."""
    if not ledger.would_exceed(tool, credits):
        return True
    if (policy or "").strip().lower() == "prompt":
        print("[credits] %s: +%g would cross its cap (%s)."
              % (tool, credits, ledger.caps.get(tool)))
    decision = over_cap_decision(policy, attended=attended,
                                 prompt_timeout=prompt_timeout, confirm_fn=confirm_fn)
    try:
        ledger.entries.append(CreditEntry(
            tool, 0.0, "estimated",
            note="over-cap %s (policy=%s, +%g would cross cap)" % (decision, policy, credits)))
        ledger._save()
    except Exception as e:  # noqa: BLE001
        sys.stderr.write("[budget] over-cap ledger entry not recorded: %s\n" % e)
    if decision == "approve":
        cap = ledger.caps.get(tool)
        if cap is not None:
            ledger.caps[tool] = cap + credits
        print("[credits] %s: over-cap spend APPROVED by policy (+%g); proceeding."
              % (tool, credits))
        return True
    print("[credits] %s: over-cap spend DECLINED (policy=%s); holding this step, "
          "continuing the rest. Raise the cap or approve to run it." % (tool, policy))
    return False

