"""Tests for campaign-mode config tuning and feroxbuster flags."""
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from prima_materia.recipe import ReconConfig
from prima_materia.canon import Config
from prima_materia import apparatus as T
from prima_materia import magnum as C


# per-client config keeps the phase-0 scan knobs

def test_dump_preserve_extra_keeps_phase0_keys():
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "recon_config.json"
        rc = ReconConfig()
        rc.engagement_name = "acme"
        rc.dump(p, redact_env_secrets=False,
                preserve_extra={"feroxbuster_depth": 1, "nuclei_rate_limit": 9,
                                "nuclei_max_rate_limit": 9, "engagement_name": "HACK"})
        cfg = Config.load(p)
        assert cfg.feroxbuster_depth == 1, cfg.feroxbuster_depth
        assert cfg.nuclei_rate_limit == 9, cfg.nuclei_rate_limit
        assert cfg.nuclei_max_rate_limit == 9, cfg.nuclei_max_rate_limit
        raw = json.loads(p.read_text())
        assert raw["engagement_name"] == "acme", raw["engagement_name"]
        rc2 = ReconConfig.load(p)
        assert rc2.engagement_name == "acme"


def test_launch_merge_simulates_phase0_tuning_sticking():
    import dataclasses
    with tempfile.TemporaryDirectory() as d:
        src = Path(d) / "src.json"
        src.write_text(json.dumps({
            "engagement_name": "client1",
            "feroxbuster_depth": 2,
            "nuclei_rate_limit": 50,
            "nuclei_max_rate_limit": 50,
            "feroxbuster_scan_limit": 1,
        }))
        rcfg = ReconConfig.load(str(src))
        rcfg.engagement_name = "client1"
        raw = json.loads(src.read_text())
        rc_fields = {f.name for f in dataclasses.fields(ReconConfig)}
        extra = {k: v for k, v in raw.items() if k not in rc_fields}
        out = Path(d) / "client1" / "recon_config.json"
        out.parent.mkdir(parents=True)
        rcfg.dump(out, redact_env_secrets=True, preserve_extra=extra)
        cfg = Config.load(out)
        assert cfg.feroxbuster_depth == 2, cfg.feroxbuster_depth
        assert cfg.nuclei_rate_limit == 50, cfg.nuclei_rate_limit
        assert cfg.nuclei_max_rate_limit == 50
        assert cfg.feroxbuster_scan_limit == 1


# resume by default, --force restarts

def test_reset_client_state_clears_markers_and_sidelines_report():
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        cdir = C._client_dir(root, "acme")
        cdir.mkdir(parents=True)
        cleared = [C.DONE_MARKER, "phase0_state.json", "recon_state.json",
                   "state.json", "final_report.partial.xlsx", "nuclei.done"]
        keep = ["scope.txt", "targets.txt", "domains.txt", "recon_config.json"]
        for f in cleared + keep + ["final_report.xlsx"]:
            (cdir / f).write_text("x")
        C._reset_client_state(root, "acme")
        for f in cleared:
            assert not (cdir / f).exists(), f"{f} should be cleared"
        for f in keep:
            assert (cdir / f).exists(), f"{f} must be kept"
        assert not (cdir / "final_report.xlsx").exists()        # moved aside
        assert (cdir / "final_report.prev.xlsx").exists()


def test_has_partial_state_true_then_false_after_reset():
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        cdir = C._client_dir(root, "acme")
        cdir.mkdir(parents=True)
        (cdir / "recon_state.json").write_text("{}")
        assert C._has_partial_state(root, "acme") is True
        assert C._is_completed(root, "acme") is False
        C._reset_client_state(root, "acme")
        assert C._has_partial_state(root, "acme") is False


# feroxbuster command flags

def _run_ferox_dryrun(tc):
    """Dry-run run_feroxbuster against one target and return the logged command."""
    import prima_materia.wordlist_select as WS
    _orig = WS.conjure_size
    WS.conjure_size = lambda *a, **k: ""
    try:
        with tempfile.TemporaryDirectory() as d:
            outdir = Path(d)
            web = outdir / "web.txt"
            web.write_text("http://t.example\n")
            clog = outdir / "commands.log"
            T.run_feroxbuster(tc, web, outdir, clog, assume_yes=True, dry_run=True)
            return clog.read_text()
    finally:
        WS.conjure_size = _orig


def test_ferox_cmd_depth3_timeout_timelimit_similar_off_when_disabled():
    tc = T.ToolConfig(feroxbuster_words_wordlist="/x/raft-words.txt",
                      feroxbuster_filter_similar=False)
    cmd = _run_ferox_dryrun(tc)
    assert " -d 3 " in " " + cmd + " ", cmd
    assert "--timeout 7" in cmd, cmd
    assert "--time-limit 30m" in cmd, cmd
    assert "--filter-similar-to" not in cmd, cmd


def test_ferox_cmd_filter_similar_on_by_default():
    tc = T.ToolConfig(feroxbuster_words_wordlist="/x/raft-words.txt")
    cmd = _run_ferox_dryrun(tc)
    assert "--filter-similar-to" in cmd, cmd
    assert "nigredo_soft404_" in cmd, cmd


def test_ferox_cmd_time_limit_omitted_when_blank():
    tc = T.ToolConfig(feroxbuster_words_wordlist="/x/raft-words.txt",
                      feroxbuster_time_limit="", feroxbuster_timeout=0)
    cmd = _run_ferox_dryrun(tc)
    assert "--time-limit" not in cmd, cmd
    assert "--timeout" not in cmd, cmd


def test_ferox_stats_reads_error_counters():
    sample = ('{"type":"statistics","timeouts":20,"requests":20584,'
              '"errors":20,"successes":78,"status_429s":5,"status_403s":670,'
              '"total_scans":39}')
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "feroxbuster_t.json"
        p.write_text(sample + "\n")
        st = T._read_ferox_stats(p)
        assert st is not None
        assert st["errors"] == 20, st
        assert st["timeouts"] == 20, st
        assert st["rate_limited"] == 5, st
