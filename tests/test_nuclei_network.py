"""Tests for the nuclei network-pass parser."""
import json

from prima_materia.nuclei_network_tool import solve_nuclei_jsonl


def test_parse_nuclei_jsonl():
    text = "\n".join([
        json.dumps({"template-id": "redis-unauth", "type": "tcp",
                    "host": "10.0.0.5:6379", "matched-at": "10.0.0.5:6379",
                    "info": {"name": "Redis Unauth", "severity": "high"}}),
        "",                                   # blank line skipped
        "not json",                           # malformed skipped
        json.dumps({"templateID": "ssh-weak", "type": "tcp",
                    "host": "10.0.0.6:22", "matched_at": "10.0.0.6:22",
                    "info": {"name": "SSH weak", "severity": "medium"}}),
    ])
    rows = solve_nuclei_jsonl(text)
    assert len(rows) == 2
    assert rows[0]["template_id"] == "redis-unauth"
    assert rows[0]["severity"] == "high"
    assert rows[1]["template_id"] == "ssh-weak"      # templateID alias handled
    assert rows[1]["matched_at"] == "10.0.0.6:22"    # matched_at alias handled


def test_parse_nuclei_jsonl_empty():
    assert solve_nuclei_jsonl("") == []


class _Tc:
    nuclei_bin = "nuclei"
    nuclei_rate_limit = 150


class _Proc:
    def __init__(self, returncode=0, stderr=""):
        self.returncode = returncode
        self.stderr = stderr
        self.stdout = ""


def _run_capture(returncode=0, stderr=""):
    """Run run_nuclei_network with shutil.which + subprocess.run stubbed; return
    the command list nuclei was invoked with."""
    import tempfile
    from prima_materia import nuclei_network_tool as nt

    captured = {}
    orig_which, orig_run = nt.shutil.which, nt.subprocess.run
    nt.shutil.which = lambda _b: "/usr/bin/nuclei"

    def _fake_run(cmd, **kw):
        captured["cmd"] = cmd
        return _Proc(returncode, stderr)

    nt.subprocess.run = _fake_run
    try:
        with tempfile.TemporaryDirectory() as d:
            nt.run_nuclei_network(_Tc(), [("10.0.0.5", 6379, "redis")], d)
    finally:
        nt.shutil.which = orig_which
        nt.subprocess.run = orig_run
    return captured["cmd"]


def test_type_filter_runs_tcp_and_javascript():
    cmd = _run_capture()
    assert cmd[cmd.index("-type") + 1] == "tcp,javascript"


def test_uses_jsonl_not_removed_json_flag():
    cmd = _run_capture()
    assert "-jsonl" in cmd
    assert "-json" not in cmd


def test_nonzero_exit_is_surfaced():
    import contextlib
    import io

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        _run_capture(returncode=2, stderr="flag provided but not defined: -json")
    out = buf.getvalue()
    assert "WARNING" in out
    assert "not defined" in out


def test_default_network_rate_is_conservative_50():
    cmd = _run_capture()
    assert cmd[cmd.index("-rl") + 1] == "50"


def test_throttled_retry_backs_off_on_flood_signal():
    import tempfile
    from prima_materia import nuclei_network_tool as nt

    cmds = []
    orig_which, orig_run = nt.shutil.which, nt.subprocess.run
    nt.shutil.which = lambda _b: "/usr/bin/nuclei"

    def _fake_run(cmd, **kw):
        cmds.append(list(cmd))
        if len(cmds) == 1:
            return _Proc(0, "dial tcp 10.0.0.5:6379: connect: connection refused")
        return _Proc(0, "")

    nt.subprocess.run = _fake_run
    try:
        with tempfile.TemporaryDirectory() as d:
            nt.run_nuclei_network(_Tc(), [("10.0.0.5", 6379, "redis")], d)
    finally:
        nt.shutil.which, nt.subprocess.run = orig_which, orig_run

    assert len(cmds) == 2
    rl0 = cmds[0][cmds[0].index("-rl") + 1]
    rl1 = cmds[1][cmds[1].index("-rl") + 1]
    assert rl0 == "50" and int(rl1) < int(rl0)


def test_flag_error_is_not_retried_as_flood():
    import tempfile
    from prima_materia import nuclei_network_tool as nt

    cmds = []
    orig_which, orig_run = nt.shutil.which, nt.subprocess.run
    nt.shutil.which = lambda _b: "/usr/bin/nuclei"

    def _fake_run(cmd, **kw):
        cmds.append(list(cmd))
        return _Proc(2, "flag provided but not defined: -json")

    nt.subprocess.run = _fake_run
    try:
        with tempfile.TemporaryDirectory() as d:
            nt.run_nuclei_network(_Tc(), [("10.0.0.5", 6379, "redis")], d)
    finally:
        nt.shutil.which, nt.subprocess.run = orig_which, orig_run
    assert len(cmds) == 1
