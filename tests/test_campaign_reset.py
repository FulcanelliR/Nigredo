"""Tests that a force reset clears state but keeps inputs."""
import tempfile
from pathlib import Path

from prima_materia.magnum import _reset_client_state, _client_dir


def test_force_reset_clears_state_keeps_inputs():
    root = Path(tempfile.mkdtemp())
    cdir = _client_dir(root, "acme")
    cdir.mkdir(parents=True, exist_ok=True)
    # inputs that survive a reset
    (cdir / "targets.txt").write_text("1.2.3.4\n")
    (cdir / "recon_config.json").write_text("{}")
    # resume state and a stale deliverable
    (cdir / "state.json").write_text('{"completed": true}')
    (cdir / "recon_state.json").write_text('{"completed": true}')
    (cdir / "subfinder.done").write_text("")
    (cdir / "final_report.xlsx").write_text("stale deliverable")

    _reset_client_state(root, "acme")

    # resume markers gone
    assert not (cdir / "state.json").exists()
    assert not (cdir / "recon_state.json").exists()
    assert not (cdir / "subfinder.done").exists()
    # inputs preserved
    assert (cdir / "targets.txt").exists(), "inputs must be preserved"
    assert (cdir / "recon_config.json").exists(), "inputs must be preserved"
    # old deliverable moved aside
    assert not (cdir / "final_report.xlsx").exists()
    assert (cdir / "final_report.prev.xlsx").exists()


if __name__ == "__main__":
    test_force_reset_clears_state_keeps_inputs()
    print("test_campaign_reset: all passed")
