"""Tests for discovery-targeting: Shodan cache fusion and feroxbuster pass plan."""
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from prima_materia import ext_select as E
from prima_materia import apparatus as T

_RAFT = "/x/raft-words.txt"
_SHODAN_NGINX = json.dumps({
    "idb:1.2.3.4": {"ip": "1.2.3.4", "hostnames": ["t.example"],
                    "cpes": ["cpe:/a:igor_sysoev:nginx"], "products": ["nginx"],
                    "os": "", "ports": [80], "vulns": [], "tags": [],
                    "source": "internetdb"}})


# Shodan cached tech fused into the index

def test_shodan_cache_fuses_tech_into_index():
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / ".shodan_cache.json").write_text(_SHODAN_NGINX)
        index = E.coagula_index(d)   # no httpx file present
        assert "t.example" in index, index
        assert "nginx" in index["t.example"], index["t.example"]
        assert "1.2.3.4" in index
        assert E.has_signal("http://t.example", index) is True
        assert E.has_signal("http://unknown.example", index) is False


# universal/critical list

def test_universal_critical_list_has_criticals_and_writes_file():
    paths = E.universal_critical_paths()
    for must in (".git/HEAD", ".env", "backup.zip", ".aws/credentials"):
        assert must in paths, must
    assert len(paths) == len(set(paths)), "list must be deduped"
    with tempfile.TemporaryDirectory() as d:
        f = E.universal_critical_file(d)
        assert Path(f).is_file()
        body = Path(f).read_text()
        assert ".env" in body and ".git/HEAD" in body


# feroxbuster pass plan

def _ferox_cmd(tc, seed_files=None):
    import prima_materia.wordlist_select as WS
    _orig = WS.conjure_size
    WS.conjure_size = lambda *a, **k: ""
    try:
        with tempfile.TemporaryDirectory() as d:
            outdir = Path(d)
            for name, content in (seed_files or {}).items():
                (outdir / name).write_text(content)
            web = outdir / "web.txt"
            web.write_text("http://t.example\n")
            clog = outdir / "commands.log"
            T.run_feroxbuster(tc, web, outdir, clog, assume_yes=True, dry_run=True)
            return clog.read_text()
    finally:
        WS.conjure_size = _orig


def test_zero_signal_skips_raft_runs_universal():
    tc = T.ToolConfig(feroxbuster_words_wordlist=_RAFT)
    cmd = _ferox_cmd(tc)
    assert "universal_critical.txt" in cmd, cmd
    assert _RAFT not in cmd, cmd                           # raft skipped


def test_deep_raft_on_unknown_runs_raft():
    tc = T.ToolConfig(feroxbuster_words_wordlist=_RAFT, deep_raft_on_unknown=True)
    cmd = _ferox_cmd(tc)
    assert _RAFT in cmd, cmd
    assert "universal_critical.txt" in cmd, cmd


def test_universal_disabled_zero_signal_falls_back_to_raft():
    tc = T.ToolConfig(feroxbuster_words_wordlist=_RAFT,
                      universal_critical_enabled=False)
    cmd = _ferox_cmd(tc)
    assert _RAFT in cmd, cmd


def test_shodan_signal_drives_targeting_and_runs_raft():
    tc = T.ToolConfig(feroxbuster_words_wordlist=_RAFT)
    cmd = _ferox_cmd(tc, seed_files={".shodan_cache.json": _SHODAN_NGINX})
    assert "highvalue_nginx.txt" in cmd, cmd
    assert _RAFT in cmd, cmd
    assert "universal_critical.txt" in cmd, cmd


def test_nuclei_default_rate_is_spec_150():
    tc = T.ToolConfig()
    assert tc.nuclei_rate_limit == 150, tc.nuclei_rate_limit
    assert tc.nuclei_max_rate_limit == 150, tc.nuclei_max_rate_limit
    assert min(tc.nuclei_rate_limit, tc.nuclei_max_rate_limit) == 150
