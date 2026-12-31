"""Tests the web-fuzz seeding and IIS server-header probe."""
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from prima_materia import assay as H
from prima_materia import apparatus as T
from prima_materia import iis_recon
from prima_materia.limbus import ScopeGuard


# seeding

def test_merge_seed_fqdns_unions_dedups_and_skips_ips():
    merged = H._merge_seed_fqdns(
        ["b.example.com"],
        ["A.Example.com", "b.example.com", "10.0.0.5", "", None])
    assert merged == ["a.example.com", "b.example.com"], merged


def test_merge_seed_fqdns_no_seeds_is_identity():
    assert H._merge_seed_fqdns(["x.com"], None) == ["x.com"]
    assert H._merge_seed_fqdns(["x.com"], []) == ["x.com"]


def test_scope_exact_hostnames_excludes_wildcards_and_ips():
    p = Path(tempfile.mkdtemp()) / "scope.txt"
    p.write_text("app.client.com\nAPI.client.com\n*.client.com\n10.0.0.0/30\n1.2.3.4\n")
    g = ScopeGuard.from_file(str(p))
    assert g.exact_hostnames() == ["api.client.com", "app.client.com"], g.exact_hostnames()


# IIS Server-header probe and gate

class _FakeProc:
    def __init__(self, stdout):
        self.stdout = stdout
        self.stderr = ""


def test_probe_http_server_parses_server_and_powered_by(monkeypatch=None):
    import prima_materia.apparatus as TT

    def fake_run(cmd, **kw):
        return _FakeProc("HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/10.0\r\n"
                         "X-Powered-By: ASP.NET\r\nContent-Type: text/html\r\n")
    orig = TT.subprocess.run
    TT.subprocess.run = fake_run
    try:
        server, powered = TT._probe_http_server("http://t/")
    finally:
        TT.subprocess.run = orig
    assert server == "Microsoft-IIS/10.0", server
    assert powered == "ASP.NET", powered
    assert iis_recon.is_iis(server, powered) is True


def test_probe_http_server_apache_is_not_iis():
    import prima_materia.apparatus as TT

    def fake_run(cmd, **kw):
        return _FakeProc("HTTP/1.1 200 OK\r\nServer: Apache/2.4.57\r\n")
    orig = TT.subprocess.run
    TT.subprocess.run = fake_run
    try:
        server, powered = TT._probe_http_server("http://t/")
    finally:
        TT.subprocess.run = orig
    assert server == "Apache/2.4.57", server
    assert iis_recon.is_iis(server, powered) is False


def test_probe_http_server_failure_returns_empty_and_gate_false():
    import prima_materia.apparatus as TT

    def boom(cmd, **kw):
        raise OSError("curl missing")
    orig = TT.subprocess.run
    TT.subprocess.run = boom
    try:
        assert TT._probe_http_server("http://t/") == ("", "")
    finally:
        TT.subprocess.run = orig
    assert iis_recon.is_iis("", "") is False
    assert iis_recon.transmute("http://t/", Path(tempfile.mkdtemp()),
                             Path(tempfile.mkdtemp()) / "cmd.log",
                             server_header="", tech="", dry_run=True) is None


# IIS path-handling detection probe

def _patch_iis_curl(code):
    """Monkeypatch iis_recon.subprocess.run to a fake returning `code`."""
    import prima_materia.iis_recon as I

    def fake_run(cmd, **kw):
        return _FakeProc(code)
    orig = I.subprocess.run
    I.subprocess.run = fake_run
    return I, orig


def test_pathhandling_probe_records_observations():
    import tempfile
    I, orig = _patch_iis_curl("200")
    try:
        obs = I.check_pathhandling_indicators(
            "http://t/", Path(tempfile.mkdtemp()) / "cmd.log")
    finally:
        I.subprocess.run = orig
    assert len(obs) == 2, obs
    assert any("triple-dot" in o and "HTTP 200" in o for o in obs), obs
    assert any("cookieless" in o and "HTTP 200" in o for o in obs), obs


def test_pathhandling_probe_dry_run_sends_nothing():
    import tempfile
    import prima_materia.iis_recon as I

    def boom(cmd, **kw):
        raise AssertionError("dry-run must not probe")
    orig = I.subprocess.run
    I.subprocess.run = boom
    try:
        assert I.check_pathhandling_indicators(
            "http://t/", Path(tempfile.mkdtemp()) / "cmd.log", dry_run=True) == []
    finally:
        I.subprocess.run = orig


def test_process_appends_patch_note_for_iis_host():
    import tempfile
    I, orig = _patch_iis_curl("200")
    try:
        f = I.transmute("http://t/", Path(tempfile.mkdtemp()),
                      Path(tempfile.mkdtemp()) / "cmd.log",
                      server_header="Microsoft-IIS/10.0", tech="")
    finally:
        I.subprocess.run = orig
    assert f is not None
    joined = " ".join(r[2] for r in f.rows())
    assert "CVE-2026-142748" in joined, joined


if __name__ == "__main__":
    for _n in [n for n in dir() if n.startswith("test_")]:
        globals()[_n]()
        print("PASS", _n)
    print("ok")
