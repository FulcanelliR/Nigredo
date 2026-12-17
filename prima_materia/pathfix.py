#!/usr/bin/env python3
"""Fix PATH so external tools resolve for the subprocesses nigredo spawns.

nigredo runs as a NORMAL USER (nmap carries cap_net_raw instead, see setup.sh),
so the common case is simply ensuring the user's own ~/go/bin / ~/.local/bin /
~/.cargo/bin are on PATH for every subprocess, since those aren't always on an
interactive shell's PATH (and uv run doesn't guarantee them). Prepending the
user's own tool dirs to the user's own PATH crosses no privilege boundary.

A $SUDO_USER bridge is retained ONLY for the optional "run under sudo" fallback:
there, sudo strips PATH and the invoking user's ~/go/bin falls off it entirely,
so we resolve that user's dirs via $SUDO_USER. (Caveat for that fallback only:
prepending user-writable dirs to root's PATH is the classic escalation vector , 
which is exactly why the default is no-sudo. Prefer the capability model.)

Idempotent and safe to call on every run; it only adds directories that exist
and aren't already on PATH.
"""
from __future__ import annotations

import os
from pathlib import Path

def _candidate_dirs() -> list[str]:
    dirs: list[str] = []

    sudo_user = os.environ.get("SUDO_USER")
    homes: list[Path] = []
    if sudo_user:
        try:
            import pwd
            homes.append(Path(pwd.getpwnam(sudo_user).pw_dir))
        except (KeyError, ImportError):
            homes.append(Path(f"/home/{sudo_user}"))
    if os.environ.get("HOME"):
        homes.append(Path(os.environ["HOME"]))
    homes.append(Path("/root"))

    for h in homes:
        dirs.append(str(h / "go" / "bin"))
        dirs.append(str(h / ".local" / "bin"))
        dirs.append(str(h / ".cargo" / "bin"))

    dirs += [
        "/usr/local/bin",
        "/usr/local/go/bin",
        "/snap/bin",
        "/opt/go/bin",
    ]
    return dirs

def _user_site_packages() -> list[str]:
    """The invoking user's Python site-packages dirs (pip install --user).

    Under sudo, a user-installed Python TOOL (e.g. dnstwist at ~/.local/bin/
    dnstwist) is found on PATH, but its launcher does `from dnstwist import run`
    and fails because root's Python can't see the module in the USER's
    ~/.local/lib/pythonX.Y/site-packages. Adding those dirs to PYTHONPATH lets
    root's Python import user-installed modules, fixing that class of tool."""
    sudo_user = os.environ.get("SUDO_USER")
    if not sudo_user:
        return []
    try:
        import pwd
        home = Path(pwd.getpwnam(sudo_user).pw_dir)
    except (KeyError, ImportError):
        home = Path(f"/home/{sudo_user}")

    base = home / ".local" / "lib"
    if not base.is_dir():
        return []
    out = []
    for py in sorted(base.glob("python*")):
        sp = py / "site-packages"
        if sp.is_dir():
            out.append(str(sp))
    return out

def repair_pythonpath(verbose: bool = True) -> list[str]:
    """Add the invoking user's site-packages to PYTHONPATH (in-process) so
    user-pip-installed Python tools work when nigredo runs under sudo."""
    dirs = _user_site_packages()
    if not dirs:
        return []
    current = os.environ.get("PYTHONPATH", "")
    parts = current.split(os.pathsep) if current else []
    have = set(parts)
    added = []
    for d in dirs:
        if d not in have:
            parts.append(d)
            have.add(d)
            added.append(d)
    if added:
        os.environ["PYTHONPATH"] = os.pathsep.join(p for p in parts if p)
        if verbose:
            print(f"[path] added {len(added)} user site-packages dir(s) to "
                  f"PYTHONPATH (sudo bridge): " + ", ".join(added))
    return added

def repair_path(verbose: bool = True) -> list[str]:
    """Prepend existing tool dirs to PATH (in-process). Returns dirs added.
    Also bridges the invoking user's site-packages into PYTHONPATH under sudo."""
    current = os.environ.get("PATH", "")
    parts = current.split(os.pathsep) if current else []
    have = set(parts)
    added: list[str] = []

    for d in _candidate_dirs():
        if not d or d in have:
            continue
        try:
            is_dir = Path(d).is_dir()
        except OSError:
            # e.g. /root/go/bin is unstattable when we run as a normal user
            # (/root is mode 700); pathlib re-raises EACCES rather than
            # returning False, so treat an unreadable candidate as absent
            # instead of crashing the whole run.
            is_dir = False
        if is_dir:
            parts.insert(0, d)
            have.add(d)
            added.append(d)

    if added:
        os.environ["PATH"] = os.pathsep.join(parts)
        if verbose:
            running_sudo = os.environ.get("SUDO_USER") is not None
            ctx = " (running under sudo)" if running_sudo else ""
            print(f"[path] added {len(added)} tool dir(s) to PATH{ctx}: "
                  + ", ".join(added))

    repair_pythonpath(verbose=verbose)
    return added
