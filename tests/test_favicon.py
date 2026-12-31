"""Tests for the favicon pivot parser."""
import json
import tempfile
from pathlib import Path

from prima_materia.favicon_tool import _extract_hash, favicon_findings


def test_extract_hash_tolerant_of_key_name():
    assert _extract_hash({"favicon": "-1830416802"}) == "-1830416802"
    assert _extract_hash({"favicon_hash": "123456"}) == "123456"
    assert _extract_hash({"favicon_path": "/favicon.ico"}) == ""   # not an int
    assert _extract_hash({"url": "https://x", "status_code": 200}) == ""


def test_favicon_findings_parse():
    with tempfile.TemporaryDirectory() as d:
        Path(d, "favicon_hashes.jsonl").write_text(
            json.dumps({"url": "https://a.example", "favicon_hash": "-12345",
                        "shodan_query": "http.favicon.hash:-12345"}) + "\n",
            encoding="utf-8")
        rows = favicon_findings(Path(d))
        assert len(rows) == 1
        assert rows[0]["favicon_hash"] == "-12345"
        assert rows[0]["shodan_query"] == "http.favicon.hash:-12345"
