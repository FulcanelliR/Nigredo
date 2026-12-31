"""Tests run_summary._completed recognition of finished runs."""
import json
import tempfile
from pathlib import Path

from prima_materia.colophon import _completed


def test_recon_state_counts_as_completed():
    d = Path(tempfile.mkdtemp())
    (d / "recon_state.json").write_text(json.dumps({"completed": True, "done": {}}))
    assert _completed(d) is True


def test_campaign_complete_marker_counts():
    d = Path(tempfile.mkdtemp())
    (d / ".campaign_complete").write_text("")
    assert _completed(d) is True


def test_phase0_state_still_counts():
    d = Path(tempfile.mkdtemp())
    (d / "state.json").write_text(json.dumps({"completed": True}))
    assert _completed(d) is True


def test_incomplete_recon_is_not_completed():
    d = Path(tempfile.mkdtemp())
    (d / "recon_state.json").write_text(json.dumps({"completed": False}))
    assert _completed(d) is False


def test_empty_dir_not_completed():
    assert _completed(Path(tempfile.mkdtemp())) is False


if __name__ == "__main__":
    for _n in list(globals()):
        if _n.startswith("test_"):
            globals()[_n]()
    print("test_run_summary_completed: all passed")
