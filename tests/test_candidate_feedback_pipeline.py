"""Integration tests for Insertion B (Tier 2 live-hit feedback) as wired into the
pipeline seam: the scope-bounded / budget-capped live probe, the stage wiring
(gating, isolation, file writing), and that the hit-conditioned words reach the
feroxbuster 'mined' pass. Pure and injected-probe; no network.

The gate-first soft-404 ordering and the per-hit / per-host caps are also covered at
the candidate_gen function level in test_candidate_gen.py; here they are re-checked
through the pipeline stage so the wiring itself is exercised.
"""
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import prima_materia.athanor as P
import prima_materia.apparatus as T
import prima_materia.ext_select as E


def _passthrough():
    """An _isolate stand-in that records the stage label and runs fn directly."""
    calls = []

    def isolate(label, fn, *a, **k):
        calls.append(label)
        return fn(*a, **k)

    return isolate, calls


# --------------------------------------------------------------------------
# stage wiring: runs with a stubbed probe, writes the feedback-mined words
# --------------------------------------------------------------------------

def test_feedback_stage_writes_words_with_stub_probe():
    real = "http://h.example.com/b/realpage"
    real2 = "http://h.example.com/c/dashboard"   # a second real dir (see R9 note below)

    def probe(url):
        if url in (real, real2):
            return {"status": 200, "body": "REAL CONTENT HERE", "length": 17}
        return {"status": 404, "body": "nf", "length": 2}

    with tempfile.TemporaryDirectory() as d:
        outdir = Path(d)
        web = outdir / "web.txt"
        web.write_text("http://h.example.com\n")
        hits = outdir / "ffuf_hits.txt"     # a path, exactly as the pipeline passes it
        hits.write_text(real + "\n" + real2 + "\n")
        isolate, calls = _passthrough()
        tc = T.ToolConfig(candidate_gen_enabled=True)
        summary = P.run_feedback_stage(
            tc, outdir, web, hits, base_domains=["example.com"], scope=None,
            isolate=isolate, dry_run=True, probe_fn=probe)
        # isolated under its own stage label (a fault can never abort the scan)
        assert calls == ["candidate-feedback"], calls
        info = summary["h.example.com"]
        # R9: a hit is not its own sibling, so genuine siblings come from crossing one
        # real directory with the other real hit's observed token.
        assert set(info["survivors"]) == {real, real2}, info
        assert len(info["siblings"]) >= 1, info
        crawl = outdir / "crawl_paths_h.example.com.txt"
        assert crawl.is_file(), list(outdir.iterdir())
        body = crawl.read_text()
        assert any(s in body.split() for s in info["siblings"]), (body, info["siblings"])
        # and the words resolve for the feroxbuster 'mined' pass accessor
        assert E.mined_paths_file("http://h.example.com/", outdir).endswith(
            "crawl_paths_h.example.com.txt")


def test_feedback_words_reach_ferox_mined_pass():
    """End to end: insertion B rewrites crawl_paths, and feroxbuster's 'mined' pass
    then carries that file (requirement: feed feroxbuster WORDS, not just roots)."""
    import prima_materia.wordlist_select as WS
    _orig = WS.conjure_size
    WS.conjure_size = lambda *a, **k: ""   # force tc wordlist, skip seclists lookup
    try:
        real = "http://t.example/b/realpage"

        def probe(url):
            if url == real:
                return {"status": 200, "body": "REAL CONTENT HERE", "length": 17}
            return {"status": 404, "body": "nf", "length": 2}

        with tempfile.TemporaryDirectory() as d:
            outdir = Path(d)
            tc = T.ToolConfig(candidate_gen_enabled=True, candidate_feed_ferox=True,
                              feroxbuster_words_wordlist="/x/raft-words.txt")
            isolate, _ = _passthrough()
            P.run_feedback_stage(tc, outdir, None, [real], base_domains=["example"],
                                 scope=None, isolate=isolate, dry_run=True,
                                 probe_fn=probe)
            assert (outdir / "crawl_paths_t.example.txt").is_file(), list(outdir.iterdir())
            web = outdir / "web.txt"
            web.write_text("http://t.example\n")
            clog = outdir / "commands.log"
            clog.write_text("")
            T.run_feroxbuster(tc, web, outdir, clog, assume_yes=True, dry_run=True)
            assert "crawl_paths_t.example.txt" in clog.read_text(), clog.read_text()
    finally:
        WS.conjure_size = _orig


# --------------------------------------------------------------------------
# gate-first soft-404 ordering, through the stage
# --------------------------------------------------------------------------

def test_feedback_stage_gate_first_end_to_end():
    uniq = "zzsecretzz"
    hit_a = "http://h.example.com/a/" + uniq     # under a catch-all directory
    hit_b = "http://h.example.com/b/realpage"      # under a real directory
    hit_c = "http://h.example.com/d/admin"         # a second real directory

    def probe(url):
        if "/a/" in url:                            # /a/ is a catch-all (stable 200)
            return {"status": 200, "body": "CATCHALL", "length": 8}
        if url in (hit_b, hit_c):                   # /b/ and /d/ are real (randoms 404)
            return {"status": 200, "body": "REAL B PAGE CONTENT", "length": 19}
        return {"status": 404, "body": "nf", "length": 2}

    with tempfile.TemporaryDirectory() as d:
        outdir = Path(d)
        isolate, _ = _passthrough()
        summary = P.run_feedback_stage(
            T.ToolConfig(candidate_gen_enabled=True), outdir, None,
            [hit_a, hit_b, hit_c],
            base_domains=["example.com"], scope=None, isolate=isolate,
            dry_run=True, probe_fn=probe)
        info = summary["h.example.com"]
        assert hit_a in info["dropped"], info
        assert hit_b in info["survivors"], info
        # gate-first: the catch-all hit's unique token never crosses onto a real dir
        assert not any(uniq in s for s in info["siblings"]), info["siblings"]
        # a genuine /b/ sibling forms by crossing /b/ with the /d/ hit's token (R9:
        # the /b/ hit itself is never re-proposed)
        assert any(s.startswith("b/") for s in info["siblings"]), info["siblings"]


# --------------------------------------------------------------------------
# default-off: no feedback stage, no probing, no new files
# --------------------------------------------------------------------------

def test_feedback_stage_disabled_is_noop():
    def boom(url):
        raise AssertionError("probe must never run when the stage is disabled")

    with tempfile.TemporaryDirectory() as d:
        outdir = Path(d)
        isolate, calls = _passthrough()
        # master switch OFF (the shipped default)
        r1 = P.run_feedback_stage(
            T.ToolConfig(), outdir, None, ["http://h.example.com/x"],
            base_domains=["example.com"], scope=None, isolate=isolate,
            dry_run=False, probe_fn=boom)
        # master ON but feedback explicitly disabled
        r2 = P.run_feedback_stage(
            T.ToolConfig(candidate_gen_enabled=True, candidate_feedback_enabled=False),
            outdir, None, ["http://h.example.com/x"], base_domains=["example.com"],
            scope=None, isolate=isolate, dry_run=False, probe_fn=boom)
        assert r1 is None and r2 is None, (r1, r2)
        assert calls == [], calls                       # the stage never ran
        assert not list(outdir.glob("crawl_paths_*.txt"))
        assert not list(outdir.glob("params_*.txt"))
        assert not list(outdir.glob("candidate_pool_*.json"))


def test_feedback_stage_dryrun_skips_live_probe():
    """A production dry-run (enabled, no injected probe) issues no live request: the
    live-probe builder is never reached, and nothing is written."""
    with tempfile.TemporaryDirectory() as d:
        outdir = Path(d)
        _orig = P._build_live_probe

        def _forbidden(*a, **k):
            raise AssertionError("no live probe may be built in a dry run")

        P._build_live_probe = _forbidden
        try:
            isolate, calls = _passthrough()
            r = P.run_feedback_stage(
                T.ToolConfig(candidate_gen_enabled=True), outdir, None,
                ["http://h.example.com/x"], base_domains=["example.com"],
                scope=None, isolate=isolate, dry_run=True, probe_fn=None)
            assert r is None, r
            assert calls == [], calls
            assert not list(outdir.glob("crawl_paths_*.txt"))
        finally:
            P._build_live_probe = _orig


# --------------------------------------------------------------------------
# the live probe: scope-bounded and budget-capped
# --------------------------------------------------------------------------

def test_live_probe_scope_bounded():
    fetched = []

    def fetch(url):
        fetched.append(url)
        return 404, "nf", ""

    probe = P.build_candidate_probe(fetch, ["example.com"], None, max_requests=0)
    # in-scope host: fetched once, shaped into the response dict
    resp = probe("http://app.example.com/x")
    assert resp == {"status": 404, "body": "nf", "length": 2, "location": ""}, resp
    assert fetched == ["http://app.example.com/x"], fetched
    # out-of-scope host: NEVER fetched, probe returns None
    assert probe("http://evil.test/x") is None
    assert fetched == ["http://app.example.com/x"], fetched


def test_live_probe_budget_bounded():
    n = {"c": 0}

    def fetch(url):
        n["c"] += 1
        return 404, "nf", ""

    # request-count backstop: only 3 live fetches, the rest short-circuit to None
    probe = P.build_candidate_probe(fetch, ["example.com"], None, max_requests=3)
    out = [probe("http://h.example.com/p%d" % i) for i in range(6)]
    assert n["c"] == 3, n
    assert sum(1 for r in out if r is not None) == 3, out
    assert sum(1 for r in out if r is None) == 3, out

    # wall-clock gate already spent: no fetch is issued at all
    m = {"c": 0}

    def fetch2(url):
        m["c"] += 1
        return 404, "nf", ""

    probe2 = P.build_candidate_probe(fetch2, ["example.com"], None, max_requests=0,
                                     budget_exceeded=lambda: True)
    assert probe2("http://h.example.com/x") is None
    assert m["c"] == 0, m


def test_fetch_adapter_shapes_probe_tuple():
    """The adapter routes through the status-preserving probe fetch
    (_candidate_http_fetch), passing proxy and timeout through, and shapes its
    (status, body) into the (status, body, location) probe tuple."""
    _orig = P._candidate_http_fetch
    seen = {}

    def _fake(url, proxy="", timeout=8.0):
        seen.update(url=url, proxy=proxy, timeout=timeout)
        return 200, "BODY"

    P._candidate_http_fetch = _fake
    try:
        fetch = P._candidate_fetch_adapter(proxy="http://127.0.0.1:8080", timeout=5.0)
        got = fetch("http://h.example.com/probe")
        assert got == (200, "BODY", ""), got
        assert seen == {"url": "http://h.example.com/probe",
                        "proxy": "http://127.0.0.1:8080", "timeout": 5.0}, seen
    finally:
        P._candidate_http_fetch = _orig


def test_candidate_http_fetch_preserves_non_2xx_status():
    """MUST-FIX #3: the probe-local fetch keeps the real status - a 4xx/5xx HTTPError
    returns (code, body) (not collapsed to (None, "") like the shared apispec fetch),
    while a genuine connection failure returns (None, ""). apispec_tool._fetch is left
    untouched for its own caller."""
    import io
    import urllib.request
    import urllib.error
    _orig = urllib.request.build_opener

    class _Resp:
        status = 200

        def read(self, n=-1):
            return b"OK BODY"

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    class _OkOpener:
        def open(self, req, timeout=None):
            return _Resp()

    class _ForbiddenOpener:
        def open(self, req, timeout=None):
            raise urllib.error.HTTPError(
                req.full_url, 403, "Forbidden", {}, io.BytesIO(b"DENIED"))

    class _DeadOpener:
        def open(self, req, timeout=None):
            raise urllib.error.URLError("connection refused")

    try:
        urllib.request.build_opener = lambda *a, **k: _OkOpener()
        assert P._candidate_http_fetch("http://h.example.com/x") == (200, "OK BODY")
        urllib.request.build_opener = lambda *a, **k: _ForbiddenOpener()
        assert P._candidate_http_fetch("http://h.example.com/x") == (403, "DENIED")
        urllib.request.build_opener = lambda *a, **k: _DeadOpener()
        assert P._candidate_http_fetch("http://h.example.com/x") == (None, "")
    finally:
        urllib.request.build_opener = _orig


if __name__ == "__main__":
    mod = sys.modules[__name__]
    fns = [getattr(mod, n) for n in dir(mod) if n.startswith("test_")]
    for fn in fns:
        fn()
        print("ok  %s" % fn.__name__)
    print("all %d passed" % len(fns))
