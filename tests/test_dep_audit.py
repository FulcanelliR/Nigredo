import builtins
import os
import sys
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from prima_materia import dep_audit as da  # noqa: E402


def test_parse_audit_flags_vulnerable_only():
    # one vulnerable dep, one clean; only the vulnerable one is reported.
    j = """{"dependencies": [
        {"name": "urllib3", "version": "2.0.0",
         "vulns": [{"id": "CVE-2026-97689", "fix_versions": ["2.8.0"]},
                   {"id": "GHSA-xxxx"}]},
        {"name": "requests", "version": "2.34.2", "vulns": []}
    ]}"""
    ok, vuln = da.parse_audit(j)
    assert ok is True, ok
    assert len(vuln) == 1, vuln
    assert vuln[0]["name"] == "urllib3", vuln
    assert vuln[0]["version"] == "2.0.0", vuln
    assert "CVE-2026-97689" in vuln[0]["ids"], vuln
    assert "GHSA-xxxx" in vuln[0]["ids"], vuln


def test_parse_audit_clean_is_ok_empty():
    j = """{"dependencies": [
        {"name": "requests", "version": "2.34.2", "vulns": []},
        {"name": "pypdf", "version": "7.4.2", "vulns": []}
    ]}"""
    ok, vuln = da.parse_audit(j)
    assert ok is True, ok
    assert vuln == [], vuln


def test_parse_audit_bare_list_form():
    j = """[{"name": "aiohttp", "version": "3.0.0",
             "vulns": [{"id": "CVE-2025-69223"}]}]"""
    ok, vuln = da.parse_audit(j)
    assert ok is True, ok
    assert vuln and vuln[0]["name"] == "aiohttp", vuln


def test_parse_audit_garbage_is_not_ok():
    # pip-audit could not run / printed an error instead of JSON.
    for bad in ("", "ERROR: no network", "Traceback (most recent call last):"):
        ok, vuln = da.parse_audit(bad)
        assert ok is False, (bad, ok)
        assert vuln == [], (bad, vuln)


def test_accept_with_risk_flag_is_true_without_input():
    # --accept-dep-risk must never block, and must not read stdin.
    def _boom(*a, **k):
        raise AssertionError("input() must not be called when accept_risk=True")
    old = builtins.input
    builtins.input = _boom
    try:
        assert da._accept("check failed", interactive=True, accept_risk=True) is True
        assert da._accept("check failed", interactive=False, accept_risk=True) is True
    finally:
        builtins.input = old


def test_accept_noninteractive_without_flag_is_false():
    # a non-interactive run with no flag cannot answer, so it must stop.
    assert da._accept("check failed", interactive=False, accept_risk=False) is False


def test_accept_interactive_reads_yes_no():
    old = builtins.input
    try:
        builtins.input = lambda *a, **k: "y"
        assert da._accept("check failed", interactive=True, accept_risk=False) is True
        builtins.input = lambda *a, **k: "n"
        assert da._accept("check failed", interactive=True, accept_risk=False) is False
        builtins.input = lambda *a, **k: ""
        assert da._accept("check failed", interactive=True, accept_risk=False) is False
    finally:
        builtins.input = old


def test_should_audit_only_for_live_commands():
    def ns(**kw):
        return SimpleNamespace(**kw)
    # live runs -> audit
    assert da.should_audit(ns(command="run", dry_run=False)) is True
    assert da.should_audit(ns(command="recon", dry_run=False)) is True
    assert da.should_audit(ns(command="engagement", dry_run=False)) is True
    assert da.should_audit(ns(command="campaign", campaign_action="run",
                              dry_run=False)) is True
    # not live -> skip
    assert da.should_audit(ns(command="init")) is False
    assert da.should_audit(ns(command="report")) is False
    assert da.should_audit(ns(command="campaign",
                              campaign_action="status")) is False
    # live command but dry-run or opted out -> skip
    assert da.should_audit(ns(command="run", dry_run=True)) is False
    assert da.should_audit(ns(command="recon", dry_run=False,
                              no_dep_audit=True)) is False


if __name__ == "__main__":
    for _name, _fn in sorted(globals().items()):
        if _name.startswith("test_") and callable(_fn):
            _fn()
            print("ok", _name)
    print("all dep_audit tests passed")
