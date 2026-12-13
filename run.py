#!/usr/bin/env python3
#
# nigredo, a two-engine recon and active-scan orchestrator for authorized
# penetration testing.
# Copyright (C) 2026 Fulcanelli Rosetta
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, either version 3 of the License, or (at your option) any
# later version.
#
# This program is distributed in the hope that it will be useful, but WITHOUT
# ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
# FOR A PARTICULAR PURPOSE. See the GNU Affero General Public License for more
# details.
#
# You should have received a copy of the GNU Affero General Public License along
# with this program. If not, see <https://www.gnu.org/licenses/>.
"""nigredo launcher.

Run this directly instead of `python -m prima_materia`:

    python run.py engagement-init
    python run.py engagement
    python run.py engagement --dry-run

This avoids the nested-package / venv name-collision issues entirely:
the code lives in the ./prima_materia/ package, and this script just calls its
entry point.
"""
import sys
import os
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

def _relaunch_under_script():
    """Capture the ENTIRE terminal session, user keystrokes and all subprocess
    output (ffuf/nuclei/ferox that write straight to the terminal), by re-exec'ing
    this run under the Unix `script` utility, which records a faithful transcript.

    A pure-Python stdout tee would MISS subprocess output that writes directly to
    the terminal fd and would miss the echo of typed input; `script` captures all
    of it. We only relaunch once (guarded by NIGREDO_TRANSCRIPT) and only if
    `script` exists and we're on a TTY (interactive). Non-interactive/automated
    runs and environments without `script` fall through and run normally.
    """
    import shutil

    if os.environ.get("NIGREDO_TRANSCRIPT"):
        return
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        return
    if shutil.which("script") is None:
        return
    if os.environ.get("NIGREDO_NO_TRANSCRIPT") == "1":
        return

    import time
    ts = time.strftime("%Y%m%d_%H%M%S")
    tdir = Path(__file__).resolve().parent / "transcripts"
    try:
        tdir.mkdir(exist_ok=True)
    except OSError:
        return
    transcript = tdir / f"nigredo_session_{ts}.txt"

    launcher = str(Path(__file__).resolve())
    inner_argv = None
    running_under_uv = bool(
        os.environ.get("UV")
        or os.environ.get("VIRTUAL_ENV")
        or os.environ.get("UV_INTERNAL__PARENT_INTERPRETER")
    )
    try:
        from prima_materia.toolsetup import _uv_bin
        uv_bin = _uv_bin()
    except Exception:
        uv_bin = ""

    import shutil as _sh
    uv_usable = bool(uv_bin) and (
        uv_bin != "uv" or _sh.which("uv") is not None or running_under_uv
    )
    if uv_usable:
        inner_argv = [uv_bin, "run", "python", launcher, *sys.argv[1:]]
    else:
        inner_argv = [sys.executable, launcher, *sys.argv[1:]]

    import shlex
    inner = " ".join(shlex.quote(a) for a in inner_argv)
    env = dict(os.environ)
    env["NIGREDO_TRANSCRIPT"] = str(transcript)

    print(f"[transcript] Recording this session to: {transcript}")
    print("[transcript] (full terminal capture incl. your input + all tool output; "
          "set NIGREDO_NO_TRANSCRIPT=1 to disable)\n")

    os.execvpe("script", ["script", "-q", "-c", inner, str(transcript)], env)

if __name__ == "__main__":
    _relaunch_under_script()
    from prima_materia.__main__ import main
    raise SystemExit(main())
