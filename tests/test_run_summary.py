"""Tests the run_summary digest."""
import json
import tempfile
from pathlib import Path

from prima_materia.colophon import coagula_run_summary, fix_run_summary


def _fixture(d):
    Path(d, "record_audit_example.com.csv").write_text("a\nb\nc\n", encoding="utf-8")
    Path(d, "apiroute_h.jsonl").write_text('{"x":1}\n{"y":2}\n', encoding="utf-8")
    Path(d, "commands.log").write_text("nmap ...\n", encoding="utf-8")
    Path(d, "results.json").write_text("{}", encoding="utf-8")
    Path(d, "aggregated_error_log.txt").write_text("boom\n", encoding="utf-8")
    Path(d, ".api_credits.json").write_text(json.dumps({"entries": [
        {"tool": "bigquery", "credits": 0.0, "kind": "estimated",
         "note": "over-cap decline (policy=decline, +9 would cross cap)"}]}), encoding="utf-8")
    Path(d, ".state.json").write_text(json.dumps({"completed": True}), encoding="utf-8")


def test_build_run_summary_structure():
    with tempfile.TemporaryDirectory() as d:
        _fixture(d)
        s = coagula_run_summary(d)
        assert s["client"] == Path(d).name
        assert s["completed"] is True
        assert set(s["stages"]) == {"record_audit", "apiroute"}
        assert s["stages"]["record_audit"]["lines"] == 3
        assert s["stage_count"] == 2
        assert "commands.log" in s["artifacts"] and "results.json" in s["artifacts"]
        assert s["has_errors"] is True
        assert s["held_for_approval"] and s["held_for_approval"][0]["tool"] == "bigquery"


def test_write_run_summary_roundtrips():
    with tempfile.TemporaryDirectory() as d:
        _fixture(d)
        p = fix_run_summary(d)
        assert p is not None and Path(p).name == "run_summary.json"
        loaded = json.loads(Path(p).read_text())
        assert loaded["completed"] is True and loaded["stage_count"] == 2


def test_empty_dir_is_safe():
    with tempfile.TemporaryDirectory() as d:
        s = coagula_run_summary(d)
        assert s["stage_count"] == 0 and s["completed"] is False and s["stages"] == {}
