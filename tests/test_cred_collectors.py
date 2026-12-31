"""Credential result collectors: the riskiest rows in the report (valid creds,
locked/dead accounts, MFA) parse external tool output, so pin the labels down."""
import importlib
import sys
import tempfile
from pathlib import Path

# A sibling test (test_adjudicator_verdict) installs a stub 'openpyxl' in
# sys.modules via setdefault; its module-level __getattr__ returns a dummy for
# every name (so even __file__ is not a real path string) and it lacks the
# submodules rubedo imports. The collectors never touch openpyxl, so when the
# stub is present, evict it and the prima_materia modules cached against it,
# then import the real openpyxl.
_opx = sys.modules.get("openpyxl")
if _opx is not None and not isinstance(getattr(_opx, "__file__", None), str):
    for _m in [k for k in list(sys.modules)
               if k == "openpyxl" or k.startswith("openpyxl.")
               or k == "prima_materia" or k.startswith("prima_materia.")]:
        del sys.modules[_m]
    importlib.invalidate_caches()

from prima_materia import rubedo as rb  # noqa: E402


def _write(d: Path, name: str, text: str):
    (d / name).write_text(text, encoding="utf-8")


def test_collect_spray_results_pass_locked_fail():
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        _write(d, "success.txt", "alice@x.com:Summer2026!\n")
        _write(d, "locked.txt", "carol@x.com:Winter2026\n")
        _write(d, "tested.txt",
               "alice@x.com:Summer2026!\ncarol@x.com:Winter2026\nbob@x.com:Spring2026\n")
        headers, rows = rb.collect_spray_results(d)
        assert headers == ["Email", "Password", "Date/Time", "Result"]
        by = {(r[0], r[3]) for r in rows}
        assert ("alice@x.com", "pass") in by
        assert ("carol@x.com", "locked") in by
        assert ("bob@x.com", "fail") in by
        # already pass/locked, so not re-counted as a failed attempt
        assert ("alice@x.com", "fail") not in by
        assert ("carol@x.com", "fail") not in by


def test_collect_spray_results_empty_when_no_files():
    with tempfile.TemporaryDirectory() as td:
        headers, rows = rb.collect_spray_results(Path(td))
        assert headers == ["Email", "Password", "Date/Time", "Result"]
        assert rows == []


def test_collect_credstuff_results_pass_mfa_dead():
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        _write(d, "acme.com_successes.txt",
               "dave:Hunter2\neve:Pass123 - MFA prompt hit\n")
        _write(d, "acme.com_locked_accounts.txt", "frank\n")
        headers, rows = rb.collect_credstuff_results(d)
        assert headers == ["User", "Password", "Date/Time", "Result", "Note"]
        by = {(r[0], r[3]) for r in rows}
        assert ("dave", "pass") in by
        assert ("eve", "mfa") in by
        assert ("frank", "dead account") in by
        eve = [r for r in rows if r[0] == "eve"][0]
        assert eve[1] == "Pass123"
        assert "MFA" in eve[4]


def test_collect_credstuff_results_empty_when_no_files():
    with tempfile.TemporaryDirectory() as td:
        headers, rows = rb.collect_credstuff_results(Path(td))
        assert headers == ["User", "Password", "Date/Time", "Result", "Note"]
        assert rows == []


if __name__ == "__main__":
    for _n in list(globals()):
        if _n.startswith("test_"):
            globals()[_n]()
            print(f"ok {_n}")
