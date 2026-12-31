"""Tests the vhostfinder wrapper, findings parser, and similarity."""
import json
import tempfile
from pathlib import Path

from prima_materia.vhostfinder.scanner import VhostFinding
from prima_materia.vhostfinder.compare import similarity
from prima_materia.vhostfinder_tool import (
    _targets_from_pool, _candidate_hosts, vhostfinder_findings,
)


def test_finding_json_includes_negotiated_protocol():
    f = VhostFinding(ip="1.2.3.4", host="admin.example.com", scheme="https",
                     port=443, status=200, content_length=1234, similarity=0.42,
                     reason="status/length differ", negotiated_protocol="h2")
    obj = f.to_json_obj()
    assert obj["negotiated_protocol"] == "h2"
    assert obj["host"] == "admin.example.com"
    assert json.loads(json.dumps(obj))["negotiated_protocol"] == "h2"


def test_finding_json_default_protocol_is_none():
    f = VhostFinding(ip="1.2.3.4", host="h", scheme="http", port=80, status=200,
                     content_length=1, similarity=0.1, reason="r")
    assert f.to_json_obj()["negotiated_protocol"] is None


def test_targets_from_pool_pins_resolved_ip():
    # each hostname is resolved once to a pinned IP (deterministic here
    # via a stubbed resolver), and targets dedup by resolved IP so two names on
    # the same backend collapse to one scan.
    import prima_materia.vhostfinder_tool as VT
    fake = {"a.example.com": "10.0.0.1", "b.example.com": "10.0.0.2",
            "c.example.com": "10.0.0.1"}          # c shares a's backend IP
    orig = VT._resolve_one
    VT._resolve_one = lambda h: fake.get(h, h)
    try:
        with tempfile.TemporaryDirectory() as d:
            Path(d, "urls.txt").write_text(
                "https://a.example.com/\n"
                "https://a.example.com/login\n"    # same origin, deduped
                "https://c.example.com/\n"         # different name, SAME IP as a
                "http://b.example.com:8080/\n"
                "ftp://skip.example.com/\n"        # non-web, skipped
                "\n", encoding="utf-8")
            targets = VT._targets_from_pool(Path(d, "urls.txt"))
            trip = {(t.ip, t.scheme, t.port) for t in targets}
            assert ("10.0.0.1", "https", 443) in trip
            assert ("10.0.0.2", "http", 8080) in trip
            assert all(t.scheme in ("http", "https") for t in targets)
            # a + c collapse on 10.0.0.1:443; b is separate -> 2 targets total
            assert len(targets) == 2, [(t.ip, t.port) for t in targets]
    finally:
        VT._resolve_one = orig


def _pr(host, status=302, location=None, body="same body", title=None):
    from prima_materia.vhostfinder.http_probe import ProbeResult
    return ProbeResult(ip="10.0.0.1", host=host, scheme="https", port=443,
                       ok=True, status=status, location=location,
                       title=title, body_text=body)


def test_decide_host_echoing_redirect_is_not_a_vhost():
    # a catch-all that redirects to whatever Host it was sent
    # (baseline -> .../<randomhost>, candidate -> .../<candidatehost>) differs
    # only by the echoed name and must NOT flag every candidate.
    from prima_materia.vhostfinder.compare import decide
    base = _pr("rnd1234.invalid", location="https://rnd1234.invalid/login")
    cand = _pr("admin.example.com", location="https://admin.example.com/login")
    d = decide(base, cand, threshold=0.9)
    assert d.is_vhost is False, d


def test_decide_distinct_redirect_path_still_flags():
    from prima_materia.vhostfinder.compare import decide
    base = _pr("rnd1234.invalid", location="https://rnd1234.invalid/login")
    cand = _pr("admin.example.com", location="https://admin.example.com/secret-panel")
    d = decide(base, cand, threshold=0.9)
    assert d.is_vhost is True, d


def test_candidate_hosts_merges_urls_and_subdomains():
    with tempfile.TemporaryDirectory() as d:
        Path(d, "urls.txt").write_text("https://www.example.com/\n", encoding="utf-8")
        Path(d, "subdomains_example_com.txt").write_text(
            "admin.example.com\napi.example.com\n# a comment\nwww.example.com\n",
            encoding="utf-8")
        hosts = _candidate_hosts(Path(d), Path(d, "urls.txt"))
        assert "www.example.com" in hosts
        assert "admin.example.com" in hosts
        assert "api.example.com" in hosts
        assert "# a comment" not in hosts        # comment dropped
        assert len(hosts) == len(set(hosts))      # deduped


def test_vhostfinder_findings_parse():
    with tempfile.TemporaryDirectory() as d:
        Path(d, "vhostfinder_findings.jsonl").write_text(
            json.dumps({"ip": "1.2.3.4", "host": "admin.example.com",
                        "scheme": "https", "port": 443, "status": 200,
                        "content_length": 100, "similarity": 0.4,
                        "negotiated_protocol": "h2", "reason": "differs"})
            + "\n", encoding="utf-8")
        rows = vhostfinder_findings(Path(d))
        assert len(rows) == 1
        assert rows[0]["negotiated_protocol"] == "h2"
        assert rows[0]["host"] == "admin.example.com"


def test_similarity_sanity():
    assert similarity("hello world foo", "hello world foo") == 1.0
    assert similarity("hello world foo", "completely different text") < 1.0


if __name__ == "__main__":
    import sys
    mod = sys.modules[__name__]
    fns = [getattr(mod, n) for n in dir(mod) if n.startswith("test_")]
    for fn in fns:
        fn()
        print(f"ok  {fn.__name__}")
    print(f"all {len(fns)} passed")
