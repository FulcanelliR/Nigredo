"""Integration tests: the opt-in candidate passes reach ffuf and feroxbuster, and
the per-host accessors resolve by host. Dry-run + command-log inspection, mirroring
the style the fuzzers already use in the test suite.
"""
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from prima_materia import ext_select as E
from prima_materia import apparatus as T


def test_ffuf_includes_bqpaths_and_mined():
    import prima_materia.ffuf_tool as F
    import prima_materia.wordlist_select as WS
    _orig = WS.conjure_size
    WS.conjure_size = lambda *a, **k: ""   # force the tc wordlist, no seclists lookup
    try:
        with tempfile.TemporaryDirectory() as d:
            outdir = Path(d)
            (outdir / "crawl_paths_t.example.txt").write_text("api/\nadmin\n")
            (outdir / "bq_paths_t.example.txt").write_text("observed/\n")
            web = outdir / "web.txt"
            web.write_text("http://t.example\n")
            clog = outdir / "commands.log"
            tc = T.ToolConfig(candidate_gen_enabled=True, candidate_feed_ffuf=True)
            F.run_ffuf(tc, web, outdir, clog, assume_yes=True, dry_run=True)
            cmd = clog.read_text()
            assert "crawl_paths_t.example.txt" in cmd, cmd     # the mined pass
            assert "bq_paths_t.example.txt" in cmd, cmd        # the parity-fix pass
    finally:
        WS.conjure_size = _orig


def test_ffuf_passes_off_by_default():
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
            clog = outdir / "commands.log"
            tc = T.ToolConfig()   # master switch OFF (default)
            F.run_ffuf(tc, web, outdir, clog, assume_yes=True, dry_run=True)
            cmd = clog.read_text()
            # even with the files present, ffuf must not add the new passes when off
            assert "crawl_paths_t.example.txt" not in cmd, cmd
            assert "bq_paths_t.example.txt" not in cmd, cmd
    finally:
        WS.conjure_size = _orig


def test_ferox_includes_mined():
    import prima_materia.wordlist_select as WS
    _orig = WS.conjure_size
    WS.conjure_size = lambda *a, **k: ""
    try:
        with tempfile.TemporaryDirectory() as d:
            outdir = Path(d)
            (outdir / "crawl_paths_t.example.txt").write_text("api/\nadmin\n")
            web = outdir / "web.txt"
            web.write_text("http://t.example\n")
            clog = outdir / "commands.log"
            tc = T.ToolConfig(feroxbuster_words_wordlist="/x/raft-words.txt",
                              candidate_gen_enabled=True, candidate_feed_ferox=True)
            T.run_feroxbuster(tc, web, outdir, clog, assume_yes=True, dry_run=True)
            cmd = clog.read_text()
            assert "crawl_paths_t.example.txt" in cmd, cmd
    finally:
        WS.conjure_size = _orig


def test_ferox_mined_off_by_default():
    import prima_materia.wordlist_select as WS
    _orig = WS.conjure_size
    WS.conjure_size = lambda *a, **k: ""
    try:
        with tempfile.TemporaryDirectory() as d:
            outdir = Path(d)
            (outdir / "crawl_paths_t.example.txt").write_text("api/\n")
            web = outdir / "web.txt"
            web.write_text("http://t.example\n")
            clog = outdir / "commands.log"
            tc = T.ToolConfig(feroxbuster_words_wordlist="/x/raft-words.txt")  # off
            T.run_feroxbuster(tc, web, outdir, clog, assume_yes=True, dry_run=True)
            assert "crawl_paths_t.example.txt" not in clog.read_text()
    finally:
        WS.conjure_size = _orig


def test_accessors_resolve_by_host():
    with tempfile.TemporaryDirectory() as d:
        Path(d, "crawl_paths_h.example.txt").write_text("a\nb\n")
        Path(d, "params_h.example.txt").write_text("q\n")
        assert E.mined_paths_file("https://h.example/", d).endswith(
            "crawl_paths_h.example.txt")
        assert E.mined_paths_file("https://other.example/", d) == ""
        assert E.params_file("https://h.example/", d).endswith("params_h.example.txt")
        assert E.params_file("https://other.example/", d) == ""


if __name__ == "__main__":
    mod = sys.modules[__name__]
    fns = [getattr(mod, n) for n in dir(mod) if n.startswith("test_")]
    for fn in fns:
        fn()
        print("ok  %s" % fn.__name__)
    print("all %d passed" % len(fns))
