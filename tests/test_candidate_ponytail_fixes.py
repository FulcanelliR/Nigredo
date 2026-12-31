"""Regression tests for the ponytail-audit fixes to the opt-in candidate-generation
engine (Tier 2 live-hit feedback). Pure and injected-probe; no network. Module-level
test_* functions, assert + tempfile, no pytest - matching the rest of the suite.

Covers the dangerous paths that previously had no test:
  - MUST-FIX #1: unstable / None fingerprint -> the hit is dropped (fail closed)
  - MUST-FIX #2: a None (status-less) hit vs a non-empty catch-all fingerprint -> dropped
  - MUST-FIX #3: a non-2xx (403) hit stays distinct from the 404 wildcard and survives,
                 through the new status-preserving probe fetch
  - MUST-FIX #4: the live probe is scope-STRICT (scope alone when set), refuses an
                 unconstrained build, and the miner pre-filter drops a third-party host
  - W2: the candidate_feed_ffuf / candidate_feed_ferox sub-gates add no passes when off
  - R7: both sibling caps 0 -> output is still bounded (hard ceiling)
  - C1: param names are never read from the JS src snippet
"""
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from prima_materia import germination as cg
from prima_materia import athanor as P
from prima_materia import apparatus as T


def _tc(**kw):
    tc = T.ToolConfig()
    tc.candidate_gen_enabled = True
    for k, v in kw.items():
        setattr(tc, k, v)
    return tc


class _Scope:
    """Minimal ScopeGuard-like object: check(host) raises when out of scope."""
    def __init__(self, allowed):
        self.allowed = set(allowed)

    def check(self, host):
        if host not in self.allowed:
            raise ValueError("out of scope: %s" % host)


# --------------------------------------------------------------------------
# MUST-FIX #1: an unclassifiable base (no stable wildcard fingerprint) fails closed
# --------------------------------------------------------------------------

def test_gate_fails_closed_on_unstable_fingerprint():
    real = "http://h.example.com/b/realpage"
    nonce = {"n": 0}

    def probe(url):
        if url == real:
            return {"status": 200, "body": "REAL", "length": 4}
        # catch-all that carries a nonce: the baseline probes are never byte-stable,
        # so soft404_fingerprint returns None and the hit must be dropped.
        nonce["n"] += 1
        return {"status": 200, "body": "page-%d" % nonce["n"], "length": 6}

    with tempfile.TemporaryDirectory() as d:
        info = cg.run_feedback_mining(_tc(), d, None, [real], probe,
                                      base_domains=["example.com"])["h.example.com"]
        assert info["dropped"] == [real], info
        assert info["survivors"] == [], info
        assert info["siblings"] == [], info
        assert not Path(d, "crawl_paths_h.example.com.txt").exists()


# --------------------------------------------------------------------------
# MUST-FIX #2: a None / status-less hit is dropped even against a stable catch-all fp
# --------------------------------------------------------------------------

def test_none_hit_dropped_against_catchall_fingerprint():
    real = "http://h.example.com/b/realpage"

    def probe(url):
        if url == real:
            return None                       # the hit fetch failed (timeout / budget)
        return {"status": 200, "body": "CATCHALL", "length": 8}   # stable catch-all

    with tempfile.TemporaryDirectory() as d:
        info = cg.run_feedback_mining(_tc(), d, None, [real], probe,
                                      base_domains=["example.com"])["h.example.com"]
        # a never-actually-fetched hit must not survive a stable fingerprint
        assert info["dropped"] == [real], info
        assert info["survivors"] == [], info


# --------------------------------------------------------------------------
# MUST-FIX #3: a real 403 stays distinct from the 404 wildcard (status preserved)
# --------------------------------------------------------------------------

def test_non_2xx_hit_survives_via_status_preserving_probe():
    hit = "http://h.example.com/admin/panel"

    def fetch(url):
        if "nigredo_probe_" in url:
            return 404, "not found", ""       # the baseline wildcard is a 404
        return 403, "Forbidden", ""           # the hit is a real 403

    probe = P.build_candidate_probe(fetch, ["example.com"], None, max_requests=0)
    with tempfile.TemporaryDirectory() as d:
        info = cg.run_feedback_mining(_tc(), d, None, [hit], probe,
                                      base_domains=["example.com"])["h.example.com"]
        # with the shared fetch (every non-2xx -> (None,"")) this 403 would have been
        # collapsed onto the 404 wildcard and dropped; the status-preserving probe
        # keeps it distinct, so it survives.
        assert info["dropped"] == [], info
        assert info["survivors"] == [hit], info


def test_candidate_probe_none_status_is_failclosed():
    """A status of None out of the fetch (genuine connection failure) yields a None
    probe response, not a fabricated empty dict."""
    def fetch(url):
        return None, "", ""

    probe = P.build_candidate_probe(fetch, ["example.com"], None, max_requests=0)
    assert probe("http://h.example.com/x") is None


# --------------------------------------------------------------------------
# MUST-FIX #4: scope-strict live probe + refusal + miner pre-filter
# --------------------------------------------------------------------------

def test_live_probe_scope_strict_when_scope_set():
    fetched = []

    def fetch(url):
        fetched.append(url)
        return 200, "ok", ""

    scope = _Scope(["in.example.com"])
    probe = P.build_candidate_probe(fetch, ["example.com"], scope, max_requests=0)
    # first-party of example.com but NOT admitted by scope: the strict gate refuses
    # (scope alone governs live traffic - never looser than the authorization list).
    assert probe("http://other.example.com/x") is None
    assert fetched == []
    # scope-admitted host: fetched and shaped
    assert probe("http://in.example.com/x") == {
        "status": 200, "body": "ok", "length": 2, "location": ""}
    assert fetched == ["http://in.example.com/x"]


def test_build_live_probe_refuses_without_scope_or_domains():
    tc = _tc()
    assert P._build_live_probe(tc, [], None) is None
    assert P._build_live_probe(tc, None, None) is None
    with tempfile.TemporaryDirectory() as d:
        r = P.run_feedback_stage(tc, d, None, ["http://x.test/a"],
                                 base_domains=[], scope=None, isolate=None,
                                 dry_run=False, probe_fn=None)
        assert r is None, r
        assert not list(Path(d).glob("crawl_paths_*.txt"))


def test_feedback_prefilter_drops_third_party_host():
    real = "http://app.example.com/b/realpage"
    hits = ["http://evil.test/admin", real]

    def probe(url):
        if url == real:
            return {"status": 200, "body": "REAL", "length": 4}
        return {"status": 404, "body": "nf", "length": 2}

    with tempfile.TemporaryDirectory() as d:
        summary = cg.run_feedback_mining(_tc(), d, None, hits, probe,
                                         base_domains=["example.com"])
        assert "evil.test" not in summary, summary        # third-party never probed
        assert "app.example.com" in summary, summary


# --------------------------------------------------------------------------
# W2: the feed sub-gates add no fuzzer passes when off (even with files present)
# --------------------------------------------------------------------------

def test_feed_subgates_add_no_passes():
    import prima_materia.ffuf_tool as F
    import prima_materia.wordlist_select as WS
    _orig = WS.conjure_size
    WS.conjure_size = lambda *a, **k: ""
    try:
        with tempfile.TemporaryDirectory() as d:
            outdir = Path(d)
            (outdir / "crawl_paths_t.example.txt").write_text("api/\n")
            (outdir / "bq_paths_t.example.txt").write_text("observed/\n")
            web = outdir / "web.txt"
            web.write_text("http://t.example\n")
            clog = outdir / "c.log"

            # ffuf: master ON but candidate_feed_ffuf OFF -> neither pass
            clog.write_text("")
            F.run_ffuf(T.ToolConfig(candidate_gen_enabled=True,
                                    candidate_feed_ffuf=False),
                       web, outdir, clog, assume_yes=True, dry_run=True)
            cff = clog.read_text()
            assert "bq_paths_t.example.txt" not in cff, cff
            assert "crawl_paths_t.example.txt" not in cff, cff

            # feroxbuster: master ON but candidate_feed_ferox OFF -> neither pass
            clog.write_text("")
            T.run_feroxbuster(T.ToolConfig(candidate_gen_enabled=True,
                                           candidate_feed_ferox=False,
                                           feroxbuster_words_wordlist="/x/raft-words.txt"),
                              web, outdir, clog, assume_yes=True, dry_run=True)
            cfx = clog.read_text()
            assert "bq_paths_t.example.txt" not in cfx, cfx
            assert "crawl_paths_t.example.txt" not in cfx, cfx
    finally:
        WS.conjure_size = _orig


# --------------------------------------------------------------------------
# R7: both caps 0 -> siblings are still bounded (hard ceiling, not unbounded)
# --------------------------------------------------------------------------

def test_siblings_bounded_when_both_caps_zero():
    pool = cg.HostPool(host="h")
    for i in range(5000):
        v = "seed%04d" % i
        pool.paths[v] = cg.Candidate(v, "path", sources={"katana"}, freq=1)
    sibs = cg.predict_siblings("http://h/dir/hit", pool, per_hit_cap=0)
    assert len(sibs) == cg._SIBLING_HARD_CEILING, len(sibs)


# --------------------------------------------------------------------------
# C1: param names never come from the JS src snippet
# --------------------------------------------------------------------------

def test_params_from_note_ignores_src_query():
    # no jsluice params, but the src URL carries its own query string: nothing read
    note = "[request] via fetch | src: https://app.example.com/main.js?v=2&cb=123"
    assert cg._params_from_note(note) == []
    # real params AND a src query: only the real param names are read
    note2 = "[xhr] via XMLHttpRequest ?token,next | src: https://x/a.js?z=1"
    assert cg._params_from_note(note2) == ["token", "next"]


if __name__ == "__main__":
    mod = sys.modules[__name__]
    fns = [getattr(mod, n) for n in dir(mod) if n.startswith("test_")]
    for fn in fns:
        fn()
        print("ok  %s" % fn.__name__)
    print("all %d passed" % len(fns))
