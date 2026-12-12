"""Tests for the nmap privilege model (Option A): runner passes --privileged on
raw-socket scans so nmap uses cap_net_raw as a non-root user, and NOT on a plain
connect scan. Wrong membership here fails silently (nmap degrades to -sT and
under-reports ports), so it's worth a direct test.

Plain-assert style, no pytest. Runs on any OS: dry_run never invokes nmap.
"""
import os
import tempfile
from pathlib import Path

from prima_materia import runner as _runner
from prima_materia.config import Config
from prima_materia.runner import (PhaseRunner, PrivilegeError, _needs_privileged,
                                  require_raw_privilege)


def test_needs_privileged_unit():
    # raw-socket / packet-crafting scans need it
    for flag in ["-sS", "-sA", "-sF", "-sN", "-sX", "-sU", "-O"]:
        assert _needs_privileged([flag, "-Pn", "1.2.3.4"]), flag
    # a plain connect scan does not
    assert not _needs_privileged(["-sT", "-sV", "-sC", "-p", "80", "1.2.3.4"])
    # nothing scan-typed at all -> no privileged flag
    assert not _needs_privileged(["-Pn", "1.2.3.4"])


def _cmdlog(fn) -> str:
    with tempfile.TemporaryDirectory() as d:
        runner = PhaseRunner(Config(), Path(d), dry_run=True)
        fn(runner)
        return (Path(d) / "commands.log").read_text()


def test_syn_sweep_gets_privileged():
    log = _cmdlog(lambda r: r.sweep(["192.0.2.1"]))
    assert "-sS" in log
    assert "--privileged" in log


def test_connect_deep_has_no_privileged():
    # deep scan defaults to -sT (connect) -> must NOT be forced privileged
    log = _cmdlog(lambda r: r.deep("192.0.2.1", "80"))
    assert "-sT" in log
    assert "--privileged" not in log


def test_stealth_sweep_gets_privileged():
    log = _cmdlog(lambda r: r.fin_sweep(["192.0.2.1"]))
    assert "-sF" in log
    assert "--privileged" in log


def _preflight(euid, cap, *, dry_run=False):
    """Run require_raw_privilege with os.geteuid and nmap_has_raw_cap faked.
    euid=None simulates a platform without geteuid (e.g. Windows). Restores
    everything afterward. Returns None or raises PrivilegeError."""
    had_geteuid = hasattr(os, "geteuid")
    saved_geteuid = os.geteuid if had_geteuid else None
    saved_cap = _runner.nmap_has_raw_cap
    try:
        if euid is None:
            if had_geteuid:
                del os.geteuid
        else:
            os.geteuid = lambda: euid
        _runner.nmap_has_raw_cap = lambda _p="": cap
        require_raw_privilege("/usr/bin/nmap", dry_run=dry_run)
    finally:
        _runner.nmap_has_raw_cap = saved_cap
        if had_geteuid:
            os.geteuid = saved_geteuid
        elif hasattr(os, "geteuid"):
            del os.geteuid


def test_preflight_dry_run_never_blocks():
    _preflight(1000, False, dry_run=True)      # would block, but dry-run exempt


def test_preflight_root_passes():
    _preflight(0, False)                        # root: capability moot


def test_preflight_no_geteuid_passes():
    _preflight(None, False)                     # non-Linux: nothing to check


def test_preflight_cap_present_passes():
    _preflight(1000, True)                      # non-root, has cap_net_raw


def test_preflight_cap_missing_raises():
    try:
        _preflight(1000, False)
    except PrivilegeError as e:
        assert "setcap" in str(e) and "cap_net_raw" in str(e)
    else:
        raise AssertionError("expected PrivilegeError when cap is missing")


def test_preflight_cap_unverifiable_raises():
    # getcap absent (None) must also hard-stop — unverified setup, don't scan
    try:
        _preflight(1000, None)
    except PrivilegeError:
        pass
    else:
        raise AssertionError("expected PrivilegeError when cap can't be verified")


if __name__ == "__main__":
    for name in [n for n in dir() if n.startswith("test_")]:
        globals()[name]()
    print("test_runner_priv: all passed")
