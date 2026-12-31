"""Tests for the campaign launcher."""
import contextlib
import os
import subprocess
import tempfile
import time
import types
from pathlib import Path

import prima_materia.magnum as C
from prima_materia.recipe import ReconConfig

@contextlib.contextmanager
def _workspace():
    prev = os.getcwd()
    with tempfile.TemporaryDirectory() as td:
        os.chdir(td)
        Path("recon_config.json").write_text(
            '{"output_dir": "results", "engagement_name": "engagement"}')
        try:
            yield Path(td)
        finally:
            os.chdir(prev)

def _mkclient(results, name, body, marker=True):
    (results / name).mkdir(parents=True, exist_ok=True)
    (results / name / "domains.txt").write_text(body)
    (results / name / "targets.txt").write_text(body)
    if marker:
        (results / name / C.CAMPAIGN_MARKER).write_text("x")

@contextlib.contextmanager
def _fake_popen(rc_for):
    orig = subprocess.Popen

    class FakePopen:
        def __init__(self, cmd, **kw):
            cfg = cmd[cmd.index("--config") + 1]
            self.client = Path(cfg).parent.name
            self._start = time.time()
            self._rc = rc_for(self.client)
            self._logf = kw.get("stdout")
            self.pid = 424242

        def poll(self):
            if time.time() - self._start > 0.2:
                if hasattr(self._logf, "close"):
                    self._logf.close()
                return self._rc
            return None

        def terminate(self):
            pass

    subprocess.Popen = FakePopen
    try:
        yield
    finally:
        subprocess.Popen = orig

def _args(**kw):
    base = dict(recon_config="recon_config.json", clients=[], max_parallel=2,
                dry_run=False, all=False, force=False)
    base.update(kw)
    return types.SimpleNamespace(**base)

def test_ready_targets_parses_and_skips_empty():
    with _workspace():
        results = Path("results")
        _mkclient(results, "acme", "# scope\nacme.com\napi.acme.com\n")
        _mkclient(results, "empty", "# nothing yet\n")
        assert C._ready_targets(results, "acme") == ["acme.com", "api.acme.com"]
        assert C._ready_targets(results, "empty") is None
        assert C._ready_targets(results, "missing") is None

def test_init_scaffolds_and_marks():
    with _workspace():
        assert C.cmd_campaign_init(_args(clients=["acme", "globex"])) == 0
        for c in ("acme", "globex"):
            assert (Path("results") / c / "targets.txt").is_file()
            assert (Path("results") / c / C.CAMPAIGN_MARKER).is_file()
        assert set(C._discover_clients(Path("results"))) == {"acme", "globex"}

def test_bare_run_refuses_and_spawns_nothing():
    with _workspace():
        results = Path("results")
        _mkclient(results, "acme", "acme.com\n")

        def _boom(*a, **k):
            raise AssertionError("bare run must not spawn")

        orig = subprocess.Popen
        subprocess.Popen = _boom
        try:
            assert C.cmd_campaign_run(_args(clients=[])) == 2
        finally:
            subprocess.Popen = orig

def test_named_client_runs_only_that_client():
    with _workspace():
        results = Path("results")
        _mkclient(results, "acme", "acme.com\n")
        _mkclient(results, "globex", "globex.com\n")
        with _fake_popen(lambda c: 0):
            rc = C.cmd_campaign_run(_args(clients=["acme"]))
        assert rc == 0
        assert (results / "acme" / "recon_config.json").is_file()
        assert not (results / "globex" / "recon_config.json").is_file()

def test_all_skips_completed_unless_forced():
    with _workspace():
        results = Path("results")
        _mkclient(results, "acme", "acme.com\n")
        _mkclient(results, "globex", "globex.com\n")
        (results / "acme" / "final_report.xlsx").write_text("done")

        with _fake_popen(lambda c: 0):
            rc = C.cmd_campaign_run(_args(all=True))
        assert rc == 0
        assert not (results / "acme" / "campaign_run.log").exists()
        assert (results / "globex" / "campaign_run.log").exists()

        with _fake_popen(lambda c: 0):
            rc = C.cmd_campaign_run(_args(all=True, force=True))
        assert rc == 0
        assert (results / "acme" / "campaign_run.log").exists()

def test_all_collects_mixed_exit_codes():
    with _workspace():
        results = Path("results")
        _mkclient(results, "acme", "acme.com\n")
        _mkclient(results, "globex", "globex.com\n")
        with _fake_popen(lambda c: 1 if c == "acme" else 0):
            rc = C.cmd_campaign_run(_args(all=True))
        assert rc == 1
        assert (results / "globex" / "recon_config.json").is_file()

def test_dry_run_spawns_nothing():
    with _workspace():
        results = Path("results")
        _mkclient(results, "acme", "acme.com\n")

        def _boom(*a, **k):
            raise AssertionError("dry-run must not spawn")

        orig = subprocess.Popen
        subprocess.Popen = _boom
        try:
            assert C.cmd_campaign_run(_args(clients=["acme"], dry_run=True)) == 0
        finally:
            subprocess.Popen = orig

def test_done_marker_marks_completed():
    with _workspace():
        results = Path("results")
        _mkclient(results, "acme", "acme.com\n")
        assert C._is_completed(results, "acme") is False
        (results / "acme" / C.DONE_MARKER).write_text("done")
        assert C._is_completed(results, "acme") is True

def test_report_file_is_completion_fallback():
    with _workspace():
        results = Path("results")
        _mkclient(results, "acme", "acme.com\n")
        (results / "acme" / "final_report.xlsx").write_text("x")
        assert C._is_completed(results, "acme") is True

def test_resume_prompt_runs_interrupted_when_confirmed(monkeypatch=None):
    import builtins
    with _workspace():
        results = Path("results")
        _mkclient(results, "globex", "globex.com\n")
        (results / "globex" / "recon_state.json").write_text('{"done":{}}')

        orig_input = builtins.input
        builtins.input = lambda *a, **k: "y"
        ran = {}
        with _fake_popen(lambda c: 0):
            try:
                rc = C.cmd_campaign_run(_args(clients=[]))
            finally:
                builtins.input = orig_input
        assert (results / "globex" / "recon_config.json").is_file()

def _write_lock(results, client, pid):
    (results / client).mkdir(parents=True, exist_ok=True)
    C._client_lock_path(results, client).write_text(str(pid))

def test_cancel_no_lock_reports_not_running():
    with _workspace():
        results = Path("results")
        _mkclient(results, "acme", "acme.com\n")  # no lock -> not running
        rc = C.cmd_campaign_cancel(_args(clients=["acme"]))
        assert rc == 1  # nothing cancelled


def test_cancel_stale_lock_is_cleared():
    with _workspace():
        results = Path("results")
        _mkclient(results, "acme", "acme.com\n")
        _write_lock(results, "acme", 4242)
        orig = C._pid_alive
        C._pid_alive = lambda pid: False  # PID is dead
        try:
            rc = C.cmd_campaign_cancel(_args(clients=["acme"]))
        finally:
            C._pid_alive = orig
        assert rc == 1  # not running
        assert not C._client_lock_path(results, "acme").exists()  # stale lock removed


def test_cancel_live_kills_only_named_client():
    import prima_materia.vitals as R
    with _workspace():
        results = Path("results")
        _mkclient(results, "acme", "acme.com\n")
        _mkclient(results, "globex", "globex.com\n")
        _write_lock(results, "acme", 111)
        _write_lock(results, "globex", 222)
        killed = []
        orig_alive, orig_kill = C._pid_alive, R.kill_pid_tree
        C._pid_alive = lambda pid: True
        R.kill_pid_tree = lambda pid, *a, **k: killed.append(pid)
        try:
            rc = C.cmd_campaign_cancel(_args(clients=["acme"]))
        finally:
            C._pid_alive, R.kill_pid_tree = orig_alive, orig_kill
        assert rc == 0
        assert killed == [111], killed  # only acme's PID
        assert not C._client_lock_path(results, "acme").exists()
        assert C._client_lock_path(results, "globex").exists()  # globex untouched


def test_skip_sends_sigint_to_live_client_only():
    import signal
    with _workspace():
        results = Path("results")
        _mkclient(results, "acme", "acme.com\n")
        _write_lock(results, "acme", 333)
        signals = []
        orig_alive, orig_kill = C._pid_alive, C.os.kill
        C._pid_alive = lambda pid: True
        C.os.kill = lambda pid, sig: signals.append((pid, sig))
        try:
            rc = C.cmd_campaign_skip(_args(clients=["acme"]))
        finally:
            C._pid_alive, C.os.kill = orig_alive, orig_kill
        assert rc == 0
        assert signals == [(333, signal.SIGINT)], signals


def test_skip_not_running_returns_nonzero():
    with _workspace():
        results = Path("results")
        _mkclient(results, "acme", "acme.com\n")  # no lock
        assert C.cmd_campaign_skip(_args(clients=["acme"])) == 1


def test_bare_run_declined_resume_leaves_alone():
    import builtins
    with _workspace():
        results = Path("results")
        _mkclient(results, "globex", "globex.com\n")
        (results / "globex" / "recon_state.json").write_text('{"done":{}}')

        orig_input = builtins.input
        builtins.input = lambda *a, **k: "n"

        def _boom(*a, **k):
            raise AssertionError("declining resume must not spawn")

        orig_popen = subprocess.Popen
        subprocess.Popen = _boom
        try:
            rc = C.cmd_campaign_run(_args(clients=[]))
        finally:
            builtins.input = orig_input
            subprocess.Popen = orig_popen
        assert not (results / "globex" / "recon_config.json").is_file()


def test_graceful_stop_is_baseexception_and_handler_installs():
    import signal
    import prima_materia.quench as I
    assert issubclass(I.GracefulStop, BaseException)
    assert not issubclass(I.GracefulStop, Exception)
    prev = signal.getsignal(signal.SIGTERM)
    try:
        assert isinstance(I.install_graceful_stop_handler(), bool)
    finally:
        try:
            signal.signal(signal.SIGTERM, prev)
        except Exception:
            pass


def test_cancel_graceful_sigterm_then_clean_exit_no_hardkill():
    import signal
    import prima_materia.vitals as R
    with _workspace():
        results = Path("results")
        _mkclient(results, "acme", "acme.com\n")
        _write_lock(results, "acme", 555)
        sent, killed = [], []
        oa, ok, okill = C._pid_alive, C.os.kill, R.kill_pid_tree
        _alive = {"n": 0}

        def _alive_then_gone(pid):
            _alive["n"] += 1
            return _alive["n"] == 1
        C._pid_alive = _alive_then_gone
        C.os.kill = lambda pid, sig: sent.append((pid, sig))
        R.kill_pid_tree = lambda pid, *a, **k: killed.append(pid)
        try:
            rc = C.cmd_campaign_cancel(_args(clients=["acme"], graceful=True,
                                             graceful_timeout=0))
        finally:
            C._pid_alive, C.os.kill, R.kill_pid_tree = oa, ok, okill
        assert rc == 0
        assert sent == [(555, signal.SIGTERM)], sent
        assert killed == [], killed               # graceful exit, no hard kill


def test_cancel_graceful_falls_back_to_hardkill_if_unresponsive():
    import signal
    import prima_materia.vitals as R
    with _workspace():
        results = Path("results")
        _mkclient(results, "acme", "acme.com\n")
        _write_lock(results, "acme", 556)
        sent, killed = [], []
        oa, ok, okill = C._pid_alive, C.os.kill, R.kill_pid_tree
        C._pid_alive = lambda pid: True           # never exits
        C.os.kill = lambda pid, sig: sent.append((pid, sig))
        R.kill_pid_tree = lambda pid, *a, **k: killed.append(pid)
        try:
            rc = C.cmd_campaign_cancel(_args(clients=["acme"], graceful=True,
                                             graceful_timeout=0))
        finally:
            C._pid_alive, C.os.kill, R.kill_pid_tree = oa, ok, okill
        assert rc == 0
        assert sent == [(556, signal.SIGTERM)], sent
        assert killed == [556], killed            # unresponsive -> hard-kill fallback
