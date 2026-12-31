# This file is part of Nigredo.
#
# Nigredo is free software: you can redistribute it and/or modify it under the
# terms of the GNU General Public License as published by the Free Software
# Foundation, either version 3 of the License, or (at your option) any later
# version. See <https://www.gnu.org/licenses/> for details.
"""Tests the report-layer merge of WAF/CDN signals."""
import csv
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from prima_materia.waf_surface import (  # noqa: E402
    _host_of, waf_from_httpx, waf_from_nuclei, waf_from_funnelweb, merge_waf,
)


def _write(p: Path, text: str) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def _fixture(outdir: Path) -> None:
    """Write httpx, nuclei, and funnelweb fixture outputs."""
    _write(outdir / "httpx_output.jsonl",
           '{"url": "https://a.example.com", "cdn_name": "cloudflare", "cdn_type": "waf"}\n'
           '{"url": "https://b.example.com", "cdn_name": "fastly", "cdn_type": "cdn"}\n'
           '{"url": "https://c.example.com", "title": "no cdn here"}\n')
    _write(outdir / "nuclei.jsonl",
           '{"template-id": "waf-detect", "matched-at": "https://a.example.com:443",'
           ' "matcher-name": "cloudflare", "info": {"severity": "info", "name": "WAF Detection"}}\n'
           '{"template-id": "waf-detect", "matched-at": "d.example.com",'
           ' "info": {"severity": "info", "name": "WAF Detection"}}\n'
           '{"template-id": "tech-detect", "matched-at": "https://a.example.com",'
           ' "matcher-name": "nginx"}\n')
    _write(outdir / "funnelweb_run" / "raw.csv",
           "Category,Detail,Source URL\n"
           "waf,Imperva,https://b.example.com/login\n"
           "server,nginx,https://b.example.com\n"
           "waf,ModSecurity,\n")


def test_host_of():
    assert _host_of("https://a.example.com:443") == "a.example.com"
    assert _host_of("d.example.com") == "d.example.com"
    assert _host_of("") == ""
    print("ok test_host_of")


def test_waf_from_httpx():
    with tempfile.TemporaryDirectory() as d:
        out = Path(d)
        _fixture(out)
        got = waf_from_httpx(out)
        assert set(got) == {"a.example.com", "b.example.com"}, got
        assert got["a.example.com"] == {"name": "cloudflare", "type": "waf"}, got
        assert got["b.example.com"] == {"name": "fastly", "type": "cdn"}, got
        assert "c.example.com" not in got
    print("ok test_waf_from_httpx")


def test_waf_from_nuclei():
    with tempfile.TemporaryDirectory() as d:
        out = Path(d)
        _fixture(out)
        got = waf_from_nuclei(out)
        assert set(got) == {"a.example.com", "d.example.com"}, got
        assert got["a.example.com"] == {"cloudflare"}, got
        assert got["d.example.com"] == set(), got
    print("ok test_waf_from_nuclei")


def test_waf_from_funnelweb():
    with tempfile.TemporaryDirectory() as d:
        out = Path(d)
        _fixture(out)
        got = waf_from_funnelweb(out)
        assert got.get("b.example.com") == {"Imperva"}, got
        assert got.get("") == {"ModSecurity"}, got
        assert "nginx" not in {v for s in got.values() for v in s}
    print("ok test_waf_from_funnelweb")


def test_merge_waf():
    with tempfile.TemporaryDirectory() as d:
        out = Path(d)
        _fixture(out)
        rows = merge_waf(out)
        by_host = {r["host"]: r for r in rows}

        assert rows[0]["host"] == "a.example.com", rows
        assert rows[1]["host"] == "b.example.com", rows

        a = by_host["a.example.com"]
        assert a["sources"] == "httpx, nuclei", a
        assert a["vendors"] == "cloudflare", a
        assert a["type"] == "waf", a
        assert a["note"] == "", a

        b = by_host["b.example.com"]
        assert b["sources"] == "httpx, funnelweb", b
        assert b["vendors"] == "Imperva, fastly", b
        assert b["type"] == "cdn", b

        dd = by_host["d.example.com"]
        assert dd["sources"] == "nuclei", dd
        assert dd["vendors"] == "", dd
        assert dd["type"] == "waf", dd
        assert dd["note"].startswith("WAF/CDN present"), dd

        site = by_host["(site-wide)"]
        assert site["vendors"] == "ModSecurity", site
        assert site["sources"] == "funnelweb", site
        assert rows[-1]["host"] == "(site-wide)", rows
    print("ok test_merge_waf")


def test_empty_outdir_is_none_worthy():
    with tempfile.TemporaryDirectory() as d:
        assert merge_waf(Path(d)) == []
    print("ok test_empty_outdir_is_none_worthy")


def _run():
    tests = [
        test_host_of,
        test_waf_from_httpx,
        test_waf_from_nuclei,
        test_waf_from_funnelweb,
        test_merge_waf,
        test_empty_outdir_is_none_worthy,
    ]
    for t in tests:
        t()
    print(f"all {len(tests)} passed")


if __name__ == "__main__":
    _run()
