# nigredo, a two-engine recon and active-scan orchestrator for authorized
# penetration testing.
# Copyright (C) 2026 Fulcanelli Rosetta
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, either version 3 of the License, or (at your option) any
# later version. It is distributed WITHOUT ANY WARRANTY; see the GNU AGPL for
# details <https://www.gnu.org/licenses/>.
"""Preflight dependency audit.

Before a live run, check the installed third-party packages against the Python
advisory database with pip-audit. If any have a known vulnerability, warn and
automatically upgrade them to a patched release, then restart so the patched
versions are the ones actually loaded. If the check cannot complete (pip-audit
missing, no network) or the auto-upgrade fails, the operator must explicitly
accept the risk before the run continues; a non-interactive run stops unless it
was started with --accept-dep-risk.

Controlled by: --no-dep-audit (skip), --accept-dep-risk (non-interactive accept),
env NIGREDO_NO_DEP_AUDIT=1 (skip), env NIGREDO_DEPAUDIT_DONE=1 (internal guard,
set on the restart so the child does not audit again).
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

_DONE_ENV = "NIGREDO_DEPAUDIT_DONE"
_SKIP_ENV = "NIGREDO_NO_DEP_AUDIT"

# Commands that do real work and so warrant the audit. Everything else
# (init/report/status/configure/...) and any --dry-run is skipped.
_LIVE_COMMANDS = ("run", "recon", "engagement")


def should_audit(args) -> bool:
    """True if this invocation is a live run that should be audited first."""
    if getattr(args, "no_dep_audit", False):
        return False
    if getattr(args, "dry_run", False):
        return False
    cmd = getattr(args, "command", None)
    if cmd in _LIVE_COMMANDS:
        return True
    if cmd == "campaign" and getattr(args, "campaign_action", None) == "run":
        return True
    return False


def parse_audit(stdout: str):
    """Parse pip-audit JSON. Return (checked_ok, vulnerable) where checked_ok is
    True only if the output was valid JSON we understood, and vulnerable is a
    list of {name, version, ids} for packages with >=1 known vulnerability."""
    try:
        data = json.loads(stdout)
    except Exception:
        return False, []
    if isinstance(data, dict):
        deps = data.get("dependencies", [])
    elif isinstance(data, list):
        deps = data
    else:
        return False, []
    if not isinstance(deps, list):
        return False, []
    vulnerable = []
    for d in deps:
        if not isinstance(d, dict):
            continue
        vs = d.get("vulns") or []
        if not vs:
            continue
        ids = [v.get("id") for v in vs
               if isinstance(v, dict) and v.get("id")]
        name = d.get("name") or ""
        if name:
            vulnerable.append({"name": name,
                               "version": d.get("version") or "",
                               "ids": ids})
    return True, vulnerable


def _run_audit():
    """Run pip-audit over the local environment. Return (stdout, stderr)."""
    try:
        r = subprocess.run(
            [sys.executable, "-m", "pip_audit", "--format", "json",
             "--progress-spinner", "off", "--local"],
            capture_output=True, text=True, errors="replace", timeout=240)
        return r.stdout or "", r.stderr or ""
    except Exception as e:  # noqa: BLE001  (missing module, timeout, OS error)
        return "", str(e)


def _upgrade(names) -> bool:
    """Upgrade the named packages to the newest release. Return True on success."""
    if not names:
        return True
    try:
        r = subprocess.run(
            [sys.executable, "-m", "pip", "install", "-U", *names],
            timeout=1800)
        return r.returncode == 0
    except Exception:  # noqa: BLE001
        return False


def _accept(reason: str, interactive: bool, accept_risk: bool) -> bool:
    """Decide whether to continue when the audit could not clear the run."""
    if accept_risk:
        print(f"[dep-audit] {reason}; continuing, risk accepted "
              "(--accept-dep-risk).", file=sys.stderr)
        return True
    if not interactive:
        print(f"[dep-audit] {reason}. This is a non-interactive run and "
              "--accept-dep-risk was not set, so the run will NOT start. "
              "Fix the dependencies, or re-run with --accept-dep-risk to "
              "proceed at your own risk.", file=sys.stderr)
        return False
    try:
        ans = input(f"[dep-audit] {reason}.\n"
                    "            Continue anyway at your own risk? [y/N] ")
    except EOFError:
        ans = ""
    return ans.strip().lower() in ("y", "yes")


def _reexec(argv) -> None:
    """Restart the tool so freshly-upgraded packages are the ones loaded. Exits."""
    env = dict(os.environ)
    env[_DONE_ENV] = "1"
    try:
        r = subprocess.run([sys.executable, "-m", "prima_materia", *argv], env=env)
    except Exception as e:  # noqa: BLE001
        print(f"[dep-audit] could not restart ({e}); continuing in the current "
              "process (upgraded on disk, but this process still holds the old "
              "imports).", file=sys.stderr)
        os.environ[_DONE_ENV] = "1"
        return
    raise SystemExit(r.returncode)


def preflight(*, interactive: bool, accept_risk: bool, argv) -> None:
    """Audit, warn, auto-fix. Return to let the run proceed; raise SystemExit to
    stop (declined) or when a restart has taken over the run."""
    if os.environ.get(_DONE_ENV) or os.environ.get(_SKIP_ENV):
        return

    print("[dep-audit] checking installed dependencies for known advisories…",
          file=sys.stderr)
    stdout, stderr = _run_audit()
    checked_ok, vulnerable = parse_audit(stdout)

    if not checked_ok:
        reason = "the dependency check could not complete"
        tail = (stderr.strip().splitlines() or [""])[-1][:160]
        if "No module named" in stderr or "pip_audit" in stderr:
            reason = "pip-audit is not installed, so dependencies were NOT checked"
        elif tail:
            reason += f" ({tail})"
        if not _accept(reason, interactive, accept_risk):
            raise SystemExit(2)
        os.environ[_DONE_ENV] = "1"
        return

    if not vulnerable:
        print("[dep-audit] clean: no known advisories in the installed "
              "dependencies.", file=sys.stderr)
        os.environ[_DONE_ENV] = "1"
        return

    for d in vulnerable:
        print(f"[dep-audit] VULNERABLE: {d['name']} {d['version']} "
              f"({', '.join(d['ids'][:6])})", file=sys.stderr)
    names = sorted({d["name"] for d in vulnerable})
    print(f"[dep-audit] upgrading {len(names)} package(s) to a patched "
          f"release: {', '.join(names)}", file=sys.stderr)

    if _upgrade(names):
        print("[dep-audit] upgrade done; restarting with the patched versions.",
              file=sys.stderr)
        _reexec(argv)  # does not return
        return

    if not _accept("the automatic upgrade of the vulnerable package(s) FAILED",
                   interactive, accept_risk):
        raise SystemExit(2)
    os.environ[_DONE_ENV] = "1"
    return
