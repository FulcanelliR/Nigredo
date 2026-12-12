"""Regression for the FunnelWeb standalone-scanner fixes (deferred-items pass).
Pure-logic / enumeration checks only — no external binaries, no network. These
modules live at the repo root (run_all.py puts it on sys.path).

Run directly (`python tests/test_scanners.py`) or via run_all.py.
"""
import tempfile
from pathlib import Path

import php_harvest
import jsluice_scan
import secret_scan
import login_detect


def test_php_variant_adds_extension_replaced_bak():
    # _variant_urls uses no instance state, so a bare instance is fine.
    h = php_harvest.PHPHarvester.__new__(php_harvest.PHPHarvester)
    urls = php_harvest.PHPHarvester._variant_urls(h, "http://x/dir/page.php")
    assert "http://x/dir/page.bak" in urls        # extension-replaced (the fix)
    assert "http://x/dir/page.php.bak" in urls     # suffix-appended still present
    assert len(urls) == len(set(urls))             # no duplicates


def test_jsluice_chunks_batches_args():
    assert list(jsluice_scan._chunks([1, 2, 3, 4, 5], 2)) == [[1, 2], [3, 4], [5]]
    assert list(jsluice_scan._chunks([], 400)) == []


def test_secret_scan_enumerates_nested_and_mjs():
    # The fix makes scan_folder recurse and include .mjs. Prove the enumeration
    # directly (detector-independent) by capturing which files scan_file visits.
    d = Path(tempfile.mkdtemp())
    (d / "top.js").write_text("x")
    sub = d / "nested"
    sub.mkdir()
    (sub / "deep.js").write_text("x")
    (d / "mod.mjs").write_text("x")
    seen = []
    orig = secret_scan.scan_file
    secret_scan.scan_file = lambda p: (seen.append(Path(p).name), [])[1]
    try:
        secret_scan.scan_folder(d)
    finally:
        secret_scan.scan_file = orig
    assert {"top.js", "deep.js", "mod.mjs"} <= set(seen)


def test_login_gate_requires_password_and_username():
    both = ('<input type="password" name="pass">'
            '<input name="username" type="text">')
    assert login_detect.detect_login(both, "http://x/login") is not None
    pw_only = '<input type="password" name="pass">'
    assert login_detect.detect_login(pw_only, "http://x/login") is None


if __name__ == "__main__":
    for _n in list(globals()):
        if _n.startswith("test_"):
            globals()[_n]()
    print("test_scanners: all passed")
