"""Tests for the shared real-targets gate."""
import tempfile
from pathlib import Path

from prima_materia.apparatus import _file_has_real_targets as has_targets


def _f(text):
    d = Path(tempfile.mkdtemp())
    p = d / "targets.txt"
    if text is not None:
        p.write_text(text, encoding="utf-8")
    return p


def test_real_line_counts():
    assert has_targets(_f("https://a.example.com/\n")) is True
    assert has_targets(_f("10.0.0.5\n")) is True


def test_blank_and_missing_are_empty():
    assert has_targets(_f("\n  \n\t\n")) is False
    assert has_targets(_f(None)) is False


def test_comment_only_is_empty():
    assert has_targets(_f("# 203.0.113.0/24\n# host.client.com\n")) is False


def test_mixed_comment_and_real_counts():
    assert has_targets(_f("# header comment\nhttps://b.example.com/\n")) is True


def test_non_utf8_does_not_crash():
    d = Path(tempfile.mkdtemp())
    p = d / "targets.txt"
    p.write_bytes(b"https://c.example.com/\n\xff\xfe raw bytes\n")
    assert has_targets(p) is True


if __name__ == "__main__":
    import sys
    mod = sys.modules[__name__]
    fns = [getattr(mod, n) for n in dir(mod) if n.startswith("test_")]
    for fn in fns:
        fn()
        print(f"ok  {fn.__name__}")
    print(f"all {len(fns)} passed")
