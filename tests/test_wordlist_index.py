"""Tests the SecLists+Assetnote wordlist consolidation index."""
import os
import tempfile
from pathlib import Path

from prima_materia import wordlist_index as WI


def _fixture(d):
    base = Path(d) / "assetnote"
    base.mkdir(parents=True, exist_ok=True)
    (base / "raft-small-directories.txt").write_text("admin\nlogin\n", encoding="utf-8")
    (base / "raft-medium-directories.txt").write_text(("x\n" * 500), encoding="utf-8")
    (base / "wordpress.fuzz.txt").write_text("wp-admin\n", encoding="utf-8")
    (base / "httparchive_directories_1m_a.txt").write_text("a\n" * 10, encoding="utf-8")
    (base / "httparchive_directories_1m_b.txt").write_text("b\n" * 1000, encoding="utf-8")
    return base


def test_find_assetnote_base_env():
    with tempfile.TemporaryDirectory() as d:
        base = _fixture(d)
        old = os.environ.get("ASSETNOTE_BASE")
        os.environ["ASSETNOTE_BASE"] = str(base)
        try:
            assert WI.find_assetnote_base() == str(base)
        finally:
            if old is None:
                os.environ.pop("ASSETNOTE_BASE", None)
            else:
                os.environ["ASSETNOTE_BASE"] = old


def test_resolve_and_ladder_from_assetnote():
    with tempfile.TemporaryDirectory() as d:
        base = _fixture(d)
        old = os.environ.get("ASSETNOTE_BASE")
        os.environ["ASSETNOTE_BASE"] = str(base)
        try:
            assert WI.resolve_list("CMS/wordpress.fuzz.txt").endswith("wordpress.fuzz.txt")
            small = WI.generic_list("directories", "small")
            assert small.endswith("raft-small-directories.txt")
            lad = WI.ladder("directories", "small")
            assert any(p.endswith("raft-small-directories.txt") for p in lad)
            assert any(p.endswith("raft-medium-directories.txt") for p in lad)
            g = WI.resolve_list("httparchive_directories_1m_*.txt")
            assert g.endswith("httparchive_directories_1m_a.txt")
            cat = WI.coagula_catalog()
            assert cat["sources"]["assetnote"]["lists"] >= 5
        finally:
            if old is None:
                os.environ.pop("ASSETNOTE_BASE", None)
            else:
                os.environ["ASSETNOTE_BASE"] = old


def test_resolve_missing_returns_empty():
    with tempfile.TemporaryDirectory() as d:
        old = os.environ.get("ASSETNOTE_BASE")
        os.environ["ASSETNOTE_BASE"] = str(Path(d) / "nonexistent")
        try:
            assert WI.resolve_list("does-not-exist.txt") == ""
        finally:
            if old is None:
                os.environ.pop("ASSETNOTE_BASE", None)
            else:
                os.environ["ASSETNOTE_BASE"] = old
