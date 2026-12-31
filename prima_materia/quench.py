"""Shared Ctrl+C pause menu for the whole run."""
from __future__ import annotations

import signal
import sys

class GracefulStop(BaseException):
    """Raised in the main thread when SIGTERM asks the run to stop cleanly."""

def install_graceful_stop_handler() -> bool:
    """Install a SIGTERM handler that raises GracefulStop. Returns True if installed."""
    def _handler(signum, frame):
        raise GracefulStop()
    try:
        signal.signal(signal.SIGTERM, _handler)
        return True
    except (ValueError, AttributeError, OSError):
        return False

def _prompt_multitarget_menu(tool_label: str, target_label: str) -> str:
    """Sub-menu for Ctrl+C on a multi-target tool. Returns 'this'|'tool'|'retry'|'quit'."""
    print(f"\n[paused] interrupted during '{tool_label}' on target "
          f"'{target_label}'. What now?")
    print("    [c] skip THIS target, continue to the next")
    print("    [w] skip the WHOLE tool, move on to the next tool")
    print("    [t] retry this target from the start")
    print("    [q] quit nigredo (progress saved)")
    mapping = {"c": "this", "w": "tool", "t": "retry", "q": "quit"}
    while True:
        try:
            choice = input("choice: ").strip().lower()
        except KeyboardInterrupt:
            print("\n[i] quitting.")
            return "quit"
        except EOFError:
            print("[i] no input available, skipping this target.")
            return "this"
        if choice in mapping:
            return mapping[choice]
        print("    please choose one of: c, w, t, q")

def _prompt_menu(label: str, resumable: bool) -> str:
    """Show the pause menu, return the chosen action. A second Ctrl+C here quits."""
    opts = ["[s] skip this tool, continue", "[t] retry this tool from the start"]
    if resumable:
        opts.append("[r] resume this tool where it paused")
    opts.append("[q] quit nigredo (progress saved)")
    print(f"\n[paused] interrupted during '{label}'. What now?")
    for o in opts:
        print(f"    {o}")
    valid = {"s", "t", "q"} | ({"r"} if resumable else set())
    while True:
        try:
            choice = input("choice: ").strip().lower()
        except KeyboardInterrupt:
            print("\n[i] quitting.")
            return "q"
        except EOFError:
            print("[i] no input available, skipping this tool.")
            return "s"
        if choice in valid:
            return choice
        print(f"    please choose one of: {', '.join(sorted(valid))}")
