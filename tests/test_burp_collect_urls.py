"""Tests for chunked URL collection."""
import tempfile
from pathlib import Path

from prima_materia import burp_export as be


def _dir():
    return Path(tempfile.mkdtemp())


def test_basic_collect_and_dedup():
    d = _dir()
    (d / "web_urls.txt").write_text(
        "https://a.example.com/\nhttps://b.example.com/x\nhttps://a.example.com/\n")
    urls = be.collect_urls(d)
    assert "https://a.example.com/" in urls
    assert "https://b.example.com/x" in urls
    assert len(urls) == 2                      # the duplicate collapsed
    assert urls == sorted(urls)


def test_url_straddling_a_chunk_boundary_is_found():
    d = _dir()
    target = "https://straddle.example.com/" + ("p" * 40)
    pad = be._CHUNK - 10
    blob = ("x" * pad) + " " + target + " end"
    (d / "gau_output.txt").write_text(blob)
    urls = be.collect_urls(d)
    assert target in urls, urls


def test_empty_dir_is_empty():
    assert be.collect_urls(_dir()) == []


if __name__ == "__main__":
    import sys
    mod = sys.modules[__name__]
    fns = [getattr(mod, n) for n in dir(mod) if n.startswith("test_")]
    for fn in fns:
        fn()
        print(f"ok  {fn.__name__}")
    print(f"all {len(fns)} passed")
