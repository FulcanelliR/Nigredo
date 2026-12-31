"""Tests for the cross-signal candidate-generation layer (Tier 1).

Covers the miners, the deterministic ranker, provenance fusion, the opt-in
default-off contract, the config-to-ToolConfig threading (MUST-FIX 1), and the
gate-first soft-404 feedback ordering (pure, injected-probe, no network).
"""
import csv
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from prima_materia import germination as cg
from prima_materia.canon import Config
from prima_materia.apparatus import ToolConfig, coagula_tool_config


# --------------------------------------------------------------------------
# miners
# --------------------------------------------------------------------------

def test_mine_crawl_paths_reduces_and_dedups():
    with tempfile.TemporaryDirectory() as d:
        Path(d, "katana_output.txt").write_text(
            "https://a.example.com/api/v1/users?x=1\n"
            "https://a.example.com/api/v1/users#frag\n"   # dupe (query/frag stripped)
            "https://a.example.com/\n"                      # bare root dropped
            "https://b.example.com/login\n",
            encoding="utf-8")
        Path(d, "gau_output.txt").write_text(
            "https://a.example.com/admin\n"
            "https://b.example.com/login?next=/\n",         # dupe path of b/login
            encoding="utf-8")
        got = cg.mine_crawl_paths(d, None, ["example.com"])
        assert got["a.example.com"] == ["admin", "api/v1/users"], got
        assert got["b.example.com"] == ["login"], got


def test_params_from_query_strings():
    with tempfile.TemporaryDirectory() as d:
        Path(d, "katana_output.txt").write_text(
            "https://h.example.com/s?a=1&b=2\n"
            "https://h.example.com/s?a=9&c=3\n",
            encoding="utf-8")
        Path(d, "gau_output.txt").write_text("", encoding="utf-8")
        got = cg.mine_params(d, None, ["example.com"])
        assert set(got["h.example.com"]) == {"a", "b", "c"}, got


def test_params_from_jsluice_note():
    with tempfile.TemporaryDirectory() as d:
        lab = Path(d, "app.example.com")
        lab.mkdir()
        with open(lab / "report.csv", "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["Category", "Detail", "Source URL", "Local Path", "Notes"])
            w.writerow(["JS Endpoint", "https://app.example.com/api/auth",
                        "https://app.example.com/main.js", "",
                        "[request] via fetch ?redirect_uri,state | src: "
                        "https://app.example.com/main.js"])
        got = cg.mine_params(d, None, ["example.com"])
        allp = set().union(*got.values()) if got else set()
        assert {"redirect_uri", "state"} <= allp, got


def test_miner_scope_gate_drops_off_scope_host():
    # core #5: an off-scope third-party host must never appear in the mined
    # crawl paths or params, even though its URLs are present in the crawl output.
    with tempfile.TemporaryDirectory() as d:
        Path(d, "katana_output.txt").write_text(
            "https://a.example.com/api/v1/users?token=abc\n"
            "https://cdn.thirdparty.net/lib/jquery.js?v=3\n",
            encoding="utf-8")
        Path(d, "gau_output.txt").write_text(
            "https://cdn.thirdparty.net/assets/app.css\n",
            encoding="utf-8")
        paths = cg.mine_crawl_paths(d, None, ["example.com"])
        params = cg.mine_params(d, None, ["example.com"])
        assert "a.example.com" in paths, paths
        assert "cdn.thirdparty.net" not in paths, paths
        assert "a.example.com" in params, params
        assert "cdn.thirdparty.net" not in params, params


# --------------------------------------------------------------------------
# ranking
# --------------------------------------------------------------------------

_W = {"w_src": 2.0, "w_freq": 1.0, "w_tech": 1.5, "w_obs": 1.0, "w_hit": 3.0}


def test_rank_is_deterministic():
    pool = cg.HostPool(host="h")
    pool.paths = {
        "a": cg.Candidate("a", "path", sources={"katana"}, freq=3),
        "b": cg.Candidate("b", "path", sources={"gau"}, freq=10, tech_match=True),
        "c": cg.Candidate("c", "path", sources={"jsluice_first"}, freq=1),
    }
    r1 = [c.value for c in cg.rank(pool, dict(_W))]
    r2 = [c.value for c in cg.rank(pool, dict(_W))]
    assert r1 == r2, (r1, r2)
    assert sorted(r1) == ["a", "b", "c"]


def test_rank_orders_by_signal():
    pool = cg.HostPool(host="h")
    pool.paths = {
        "hitone": cg.Candidate("hitone", "path", sources={"hit"}, freq=2,
                               hit_adjacent=True, crawl_observed=False),
        "jsluicetech": cg.Candidate("jsluicetech", "path", sources={"jsluice_first"},
                                    freq=2, tech_match=True, crawl_observed=True),
        "gauold": cg.Candidate("gauold", "path", sources={"gau"}, freq=2,
                               crawl_observed=True),
    }
    order = [c.value for c in cg.rank(pool, dict(_W))]
    assert order == ["hitone", "jsluicetech", "gauold"], order


def test_min_source_trust_filter():
    pool = cg.HostPool(host="h")
    pool.paths = {
        "keep": cg.Candidate("keep", "path", sources={"katana"}, freq=1),   # 0.80
        "drop": cg.Candidate("drop", "path", sources={"seclists"}, freq=1),  # 0.20
    }
    w = dict(_W)
    w["min_source_trust"] = 0.5
    vals = [c.value for c in cg.rank(pool, w)]
    assert vals == ["keep"], vals


def test_per_host_cap_enforced():
    pool = cg.HostPool(host="h")
    for i in range(5000):
        v = "p%05d" % i
        pool.paths[v] = cg.Candidate(v, "path", sources={"katana"}, freq=i)
    w = dict(_W)
    w["per_host_cap"] = 2000
    out = cg.rank(pool, w)
    assert len(out) == 2000, len(out)           # per_host_cap bound enforced
    # C3: the frequency term is capped (min(log1p(freq), 2.0)), so above the
    # saturation point (~freq 6) freq no longer differentiates; ranking stays
    # deterministic, and the sub-saturation low-freq candidates rank last and are
    # the ones cut by the cap.
    assert [c.value for c in out] == [c.value for c in cg.rank(pool, w)]
    kept = {c.value for c in out}
    assert not ({"p00000", "p00001", "p00006"} & kept), "low-freq items should be cut"


def test_provenance_preserved():
    with tempfile.TemporaryDirectory() as d:
        Path(d, "katana_output.txt").write_text(
            "https://app.example.com/api/v2/users\n", encoding="utf-8")
        lab = Path(d, "app.example.com")
        lab.mkdir()
        with open(lab / "report.csv", "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["Category", "Detail", "Source URL", "Local Path", "Notes"])
            w.writerow(["JS Endpoint", "https://app.example.com/api/v2/users",
                        "https://app.example.com/a.js", "",
                        "[request] via fetch | src: https://app.example.com/a.js"])
        pool = cg.build_pool(d, "app.example.com", {}, base_domains=["example.com"])
        c = pool.paths["api/v2/users"]
        assert c.sources == {"katana", "jsluice_first"}, c.sources
        assert c.freq == 2, c.freq


# --------------------------------------------------------------------------
# opt-in / config threading
# --------------------------------------------------------------------------

def test_opt_in_default_off():
    with tempfile.TemporaryDirectory() as d:
        Path(d, "katana_output.txt").write_text(
            "https://h.example.com/a\n", encoding="utf-8")
        tc = ToolConfig()   # candidate_gen_enabled defaults False
        r1 = cg.run_crawl_mining(tc, d, Path(d) / "web.txt", None, None,
                                 base_domains=["example.com"])
        r2 = cg.run_feedback_mining(tc, d, Path(d) / "web.txt", [],
                                    lambda u: {}, base_domains=["example.com"])
        assert r1 is None
        assert r2 == {}
        assert not list(Path(d).glob("crawl_paths_*.txt"))
        assert not list(Path(d).glob("params_*.txt"))
        assert not list(Path(d).glob("candidate_pool_*.json"))


def test_config_threads_to_toolconfig():
    cfg = Config()
    cfg.candidate_gen_enabled = True        # bool
    cfg.candidate_per_host_cap = 123         # int
    cfg.candidate_rank_w_hit = 9.5           # float
    cfg.candidate_ranker = "model"           # str
    tc = coagula_tool_config(cfg)
    assert tc.candidate_gen_enabled is True
    assert tc.candidate_per_host_cap == 123
    assert tc.candidate_rank_w_hit == 9.5
    assert tc.candidate_ranker == "model"
    # a fresh Config keeps the shipped defaults (off, 2000)
    assert Config().candidate_gen_enabled is False
    assert Config().candidate_per_host_cap == 2000


def test_run_crawl_mining_writes_ranked_artifacts_when_on():
    with tempfile.TemporaryDirectory() as d:
        Path(d, "katana_output.txt").write_text(
            "https://h.example.com/api/v1/users?token=abc\n"
            "https://h.example.com/admin\n", encoding="utf-8")
        Path(d, "gau_output.txt").write_text("", encoding="utf-8")
        tc = ToolConfig()
        tc.candidate_gen_enabled = True
        cg.run_crawl_mining(tc, d, Path(d) / "web.txt", Path(d) / "katana_output.txt",
                            None, base_domains=["example.com"])
        crawl = Path(d, "crawl_paths_h.example.com.txt")
        params = Path(d, "params_h.example.com.txt")
        assert crawl.is_file(), list(Path(d).iterdir())
        body = crawl.read_text().split()
        assert "admin" in body and "api/v1/users" in body, body
        assert params.is_file()
        assert "token" in params.read_text().split()
        # dry-run writes nothing even when enabled
        with tempfile.TemporaryDirectory() as d2:
            Path(d2, "katana_output.txt").write_text(
                "https://h.example.com/x\n", encoding="utf-8")
            cg.run_crawl_mining(tc, d2, Path(d2) / "web.txt", None, None,
                                base_domains=["example.com"], dry_run=True)
            assert not list(Path(d2).glob("crawl_paths_*.txt"))


# --------------------------------------------------------------------------
# soft-404 gate-first feedback (the hard part)
# --------------------------------------------------------------------------

def _enabled_tc(**kw):
    tc = ToolConfig()
    tc.candidate_gen_enabled = True
    for k, v in kw.items():
        setattr(tc, k, v)
    return tc


def test_soft404_poisoning_suppresses_feedback():
    def probe(url):
        return {"status": 200, "body": "WELCOME", "length": 7}  # catch-all for everything

    fp = cg.soft404_fingerprint("http://h.example.com/a", probe, probes=3, strategies=4)
    assert fp is not None
    hits = ["http://h.example.com/a/x", "http://h.example.com/a/y",
            "http://h.example.com/a/z"]
    for hit in hits:
        assert cg.is_soft404(probe(hit), fp) is True
    with tempfile.TemporaryDirectory() as d:
        summary = cg.run_feedback_mining(_enabled_tc(), d, None, hits, probe,
                                         base_domains=["example.com"])
        info = summary["h.example.com"]
        assert len(info["dropped"]) == 3, info
        assert info["siblings"] == [], info
        # all hits dropped -> no mined file written, no hit-adjacent candidates
        assert not Path(d, "crawl_paths_h.example.com.txt").exists()


def test_soft404_negative_control():
    # two real hits in different directories so genuine (non-hit) siblings can form
    # by crossing one dir with the other's observed token (R9 excludes the hits
    # themselves, so a single hit in a single dir would correctly yield none).
    real = "http://h.example.com/b/realpage"
    real2 = "http://h.example.com/c/dashboard"

    def probe(url):
        if url in (real, real2):
            return {"status": 200, "body": "REAL CONTENT HERE", "length": 17}
        return {"status": 404, "body": "not found", "length": 9}

    fp = cg.soft404_fingerprint("http://h.example.com/b", probe, probes=3, strategies=4)
    assert fp is not None                      # randoms are stable (all 404)
    assert cg.is_soft404(probe(real), fp) is False
    with tempfile.TemporaryDirectory() as d:
        summary = cg.run_feedback_mining(_enabled_tc(), d, None, [real, real2], probe,
                                         base_domains=["example.com"])
        info = summary["h.example.com"]
        assert info["dropped"] == [], info
        assert set(info["survivors"]) == {real, real2}, info
        assert len(info["siblings"]) >= 1, info
        # R9: no confirmed hit path is re-proposed as its own sibling
        assert "b/realpage" not in info["siblings"], info
        assert "c/dashboard" not in info["siblings"], info


def test_soft404_mixed_host():
    uniq = "zzsecretzz"
    hit_a = "http://h.example.com/a/" + uniq      # under a catch-all dir -> dropped
    hit_b = "http://h.example.com/b/realpage"       # under a real dir -> survivor
    hit_c = "http://h.example.com/d/admin"          # a second real dir -> survivor

    def probe(url):
        # /a/ is a catch-all: every path under it returns a stable 200
        if "/a/" in url:
            return {"status": 200, "body": "CATCHALL", "length": 8}
        # /b/ and /d/ are real: randoms 404, only the real pages return 200
        if url in (hit_b, hit_c):
            return {"status": 200, "body": "REAL B PAGE CONTENT", "length": 19}
        return {"status": 404, "body": "nf", "length": 2}

    with tempfile.TemporaryDirectory() as d:
        summary = cg.run_feedback_mining(_enabled_tc(), d, None, [hit_a, hit_b, hit_c],
                                         probe, base_domains=["example.com"])
        info = summary["h.example.com"]
        assert hit_a in info["dropped"], info
        assert hit_b in info["survivors"] and hit_c in info["survivors"], info
        # gate-first: the catch-all hit's unique token never crosses onto a real dir
        assert not any(uniq in s for s in info["siblings"]), info["siblings"]
        # a genuine /b/ sibling forms by crossing /b/ with the /d/ hit's token
        assert any(s.startswith("b/") for s in info["siblings"]), info["siblings"]
        # R9: the confirmed hit path itself is not re-proposed
        assert "b/realpage" not in info["siblings"], info


def test_feedback_budget_bounded():
    def probe(url):
        if "nigredo_probe_" in url:            # random wildcard probe -> 404 (real dir)
            return {"status": 404, "body": "nf", "length": 2}
        return {"status": 200, "body": "ok page content", "length": 15}

    hits = ["http://h.example.com/d%02d/leaf%02d" % (i, i) for i in range(40)]

    # (1) per-hit cap binds: generous host cap, per-hit cap 10
    with tempfile.TemporaryDirectory() as d:
        info = cg.run_feedback_mining(
            _enabled_tc(candidate_per_hit_cap=10, candidate_per_host_cap=1000000),
            d, None, hits, probe, base_domains=["example.com"])["h.example.com"]
        assert len(info["siblings"]) >= 1, info          # not vacuous
        by_dir = {}
        for s in info["siblings"]:
            pref = s.rsplit("/", 1)[0] if "/" in s else ""
            by_dir[pref] = by_dir.get(pref, 0) + 1
        assert all(v <= 10 for v in by_dir.values()), by_dir

    # (2) per-host cap binds: tight host cap of 100
    with tempfile.TemporaryDirectory() as d:
        info = cg.run_feedback_mining(
            _enabled_tc(candidate_per_hit_cap=10, candidate_per_host_cap=100),
            d, None, hits, probe, base_domains=["example.com"])["h.example.com"]
        assert 1 <= len(info["siblings"]) <= 100, len(info["siblings"])


if __name__ == "__main__":
    mod = sys.modules[__name__]
    fns = [getattr(mod, n) for n in dir(mod) if n.startswith("test_")]
    for fn in fns:
        fn()
        print("ok  %s" % fn.__name__)
    print("all %d passed" % len(fns))
