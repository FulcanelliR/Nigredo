"""Tests that fuzzers skip a blank-only target file but pass a real one."""
import io
import sys
import tempfile
from pathlib import Path

import prima_materia.apparatus as T
import prima_materia.ffuf_tool as F

def _tmp() -> Path:
    return Path(tempfile.mkdtemp())

def _capture(fn) -> str:
    buf = io.StringIO()
    old = sys.stdout
    sys.stdout = buf
    try:
        fn()
    finally:
        sys.stdout = old
    return buf.getvalue()

def test_blank_only_file_is_skipped_with_reason():
    """A whitespace-only urls.txt is skipped by all three fuzzers."""
    d = _tmp()
    blank = d / "urls.txt"
    blank.write_text("\n  \n\t\n")
    assert blank.stat().st_size > 0, "precondition: file must pass the old size gate"
    cmdlog = d / "c.log"
    cmdlog.write_text("")
    tc = T.ToolConfig()

    out_ffuf = _capture(
        lambda: F.run_ffuf(tc, blank, d, cmdlog, assume_yes=True, dry_run=True))
    out_ferox = _capture(
        lambda: T.run_feroxbuster(tc, blank, d, cmdlog, assume_yes=True, dry_run=True))
    out_nuclei = _capture(
        lambda: T.run_nuclei(tc, blank, d, cmdlog, assume_yes=True, dry_run=True))

    assert "skipping" in out_ffuf and "blank-only" in out_ffuf, out_ffuf
    assert "skipping" in out_ferox and "blank-only" in out_ferox, out_ferox
    assert "skipping" in out_nuclei and "blank-only" in out_nuclei, out_nuclei

def test_real_file_passes_the_guard():
    """A urls.txt with a real target must NOT trip the 'no web targets' guard."""
    d = _tmp()
    real = d / "real.txt"
    real.write_text("https://10.0.0.1\n")
    cmdlog = d / "c.log"
    cmdlog.write_text("")
    tc = T.ToolConfig()

    out = _capture(
        lambda: F.run_ffuf(tc, real, d, cmdlog, assume_yes=True, dry_run=True))
    assert "no web targets" not in out, \
        f"real target file was wrongly skipped: {out!r}"

def test_helpers_agree_on_blank_vs_real():
    """The pipeline and tools helpers must classify targets identically."""
    import prima_materia.athanor as P
    d = _tmp()
    real = d / "r.txt"
    real.write_text("https://x\n")
    blank = d / "b.txt"
    blank.write_text("\n\n")
    assert P._has_real_targets(real) is T._file_has_real_targets(real) is True
    assert P._has_real_targets(blank) is T._file_has_real_targets(blank) is False

if __name__ == "__main__":
    test_blank_only_file_is_skipped_with_reason()
    test_real_file_passes_the_guard()
    test_helpers_agree_on_blank_vs_real()
    print("test_entry_guards: all passed")
