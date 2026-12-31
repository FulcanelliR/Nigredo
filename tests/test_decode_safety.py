"""Tests that scan-path reads are decode-safe and decode crashes are surfaced."""
import io
import sys
import tempfile
from pathlib import Path

import prima_materia.athanor as P
import prima_materia.__main__ as M

def _tmp() -> Path:
    return Path(tempfile.mkdtemp())

def test_load_lines_is_decode_safe():
    """A gau-like file with a 0x92 byte ~84KB in must read without crashing."""
    d = _tmp()
    big = d / "gau_out.txt"
    big.write_bytes(
        ("https://example.com/p\n" * 3500).encode()
        + b"https://example.com/it\x92s-here\n"
    )
    lines = P._load_lines(big)
    assert len(lines) == 3501, f"expected 3501 lines, got {len(lines)}"

def test_has_real_targets_semantics():
    """Non-blank-line detection, including a decode-safe line with 0x92."""
    d = _tmp()
    real = d / "real.txt"
    real.write_text("https://10.0.0.1\n")
    blank = d / "blank.txt"
    blank.write_text("\n  \n\t\n")
    smart = d / "smart.txt"
    smart.write_bytes(b"https://example.com/what\x92s\n")

    assert P._has_real_targets(real) is True
    assert P._has_real_targets(blank) is False
    assert P._has_real_targets(d / "nope.txt") is False
    assert P._has_real_targets(smart) is True

def test_phase0_surfaces_decode_crash_not_masks_it():
    """A decode error in the scan phase is surfaced as a visible ERROR."""
    class _Args:
        config = None
        dry_run = False
        yes = True

    orig = M.Config.load

    def _boom(*a, **k):
        b"\x92".decode("utf-8")

    M.Config.load = staticmethod(_boom)
    buf = io.StringIO()
    old = sys.stderr
    sys.stderr = buf
    try:
        ret = M._run_phase0(_Args(), "acme", ["example.com"])
    finally:
        sys.stderr = old
        M.Config.load = orig

    err = buf.getvalue()
    assert ret is False
    assert "CRASHED on a text-decoding error" in err, \
        "decode crash was not surfaced as an ERROR"
    assert not ("active scan not run" in err and "ERROR" not in err), \
        "decode crash was masked as a benign notice"

if __name__ == "__main__":
    test_load_lines_is_decode_safe()
    test_has_real_targets_semantics()
    test_phase0_surfaces_decode_crash_not_masks_it()
    print("test_decode_safety: all passed")
