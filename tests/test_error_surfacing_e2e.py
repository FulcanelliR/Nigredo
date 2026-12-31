"""Tests that recorded tool failures surface in the master error log."""
import tempfile
from pathlib import Path

from prima_materia import scribe as audit
from prima_materia import codex as workbook


def _outdir():
    return Path(tempfile.mkdtemp())


def test_crashed_and_budget_capped_tools_surface_in_master_errors():
    d = _outdir()
    audit.append_error(d, "nuclei", "RuntimeError: template engine blew up",
                        completed=False)
    audit.append_error(d, "feroxbuster",
                        "partial coverage: client time budget 2h spent after "
                        "7201s; 3 target(s) not scanned", completed=True)
    # a recon tool that failed and logged to commands.log
    (d / "commands.log").write_text("[gau] FAILED: ConnectionError: timed out\n")

    rows = workbook.collect_master_errors(d)
    by_tool = {}
    for tool, line in rows:
        by_tool.setdefault(tool, []).append(line)

    assert "nuclei" in by_tool, by_tool
    assert any("RuntimeError" in ln for ln in by_tool["nuclei"])
    assert "feroxbuster" in by_tool, by_tool
    assert any("partial coverage" in ln and "budget" in ln
               for ln in by_tool["feroxbuster"])
    assert "gau" in by_tool, by_tool
    assert any("FAILED" in ln for ln in by_tool["gau"])
    # sorted by tool
    tools = [r[0] for r in rows]
    assert tools == sorted(tools), tools


def test_clean_run_has_no_master_errors():
    d = _outdir()
    (d / "commands.log").write_text("[nuclei] ran clean\n[ffuf] 12 hits\n")
    assert workbook.collect_master_errors(d) == []


def test_completed_with_error_is_distinguished_from_crash():
    d = _outdir()
    audit.append_error(d, "testssl", "handshake failed on 1 host", completed=True)
    text = (d / "testssl_errors.txt").read_text()
    assert "completed-with-error" in text
    d2 = _outdir()
    audit.append_error(d2, "testssl", "segfault", completed=False)
    assert "did-not-complete" in (d2 / "testssl_errors.txt").read_text()


if __name__ == "__main__":
    import sys
    mod = sys.modules[__name__]
    fns = [getattr(mod, n) for n in dir(mod) if n.startswith("test_")]
    for fn in fns:
        fn()
        print(f"ok  {fn.__name__}")
    print(f"all {len(fns)} passed")
