"""Tests for nomore403 result parsing."""
import sys
import json
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from prima_materia import nomore403_tool as N


def _write(tmp, name, text):
    p = Path(tmp) / name
    p.write_text(text)
    return p


def test_json_array_with_status_code():
    tmp = tempfile.mkdtemp()
    p = _write(tmp, "nomore403.jsonl", json.dumps([
        {"status_code": 403, "content_length": 276, "technique": "default",
         "payload": "http://t/admin"},
        {"status_code": 200, "content_length": 12, "technique": "path-case",
         "payload": "http://t/Admin"},
        {"status_code": 404, "content_length": 9, "technique": "double-encoding",
         "payload": "http://t/adm%256e"},
    ]))
    out = N.solve_results(p)
    assert len(out) == 1, [f.__dict__ for f in out]
    f = out[0]
    assert f.status_to == "200" and f.status_from == "403"
    assert f.technique == "path-case"
    assert f.url == "http://t/admin", f.url
    assert f.item == "http://t/Admin", f.item


def test_verb_and_header_mutations_attributed_to_target():
    """Verb/header mutations are attributed to the target URL."""
    tmp = tempfile.mkdtemp()
    p = _write(tmp, "nomore403.jsonl", json.dumps([
        {"status_code": 403, "technique": "default", "payload": "http://t/secret"},
        {"status_code": 200, "technique": "verbs", "payload": "OPTIONS"},
        {"status_code": 200, "technique": "headers", "payload": "X-Original-URL: /"},
    ]))
    out = N.solve_results(p)
    assert len(out) == 2, [f.__dict__ for f in out]
    assert all(f.url == "http://t/secret" for f in out), [f.url for f in out]
    items = sorted(f.item for f in out)
    assert items == ["OPTIONS", "X-Original-URL: /"], items


def test_multiple_targets_keep_their_own_anchor():
    tmp = tempfile.mkdtemp()
    p = _write(tmp, "nomore403.jsonl", json.dumps([
        {"status_code": 403, "technique": "default", "payload": "http://t/a"},
        {"status_code": 200, "technique": "verbs", "payload": "OPTIONS"},
        {"status_code": 403, "technique": "default", "payload": "http://t/b"},
        {"status_code": 200, "technique": "path-case", "payload": "http://t/B"},
    ]))
    out = N.solve_results(p)
    by_item = {f.item: f.url for f in out}
    assert by_item["OPTIONS"] == "http://t/a", by_item
    assert by_item["http://t/B"] == "http://t/b", by_item


def test_suspicious_mutation_flagged_and_downranked():
    """Suspicious mutations are kept but ranked below clean hits."""
    tmp = tempfile.mkdtemp()
    p = _write(tmp, "nomore403.jsonl", json.dumps([
        {"status_code": 403, "technique": "default", "payload": "http://t/blocked"},
        {"status_code": 200, "technique": "midpaths", "payload": "http://t/blocked/.."},
        {"status_code": 200, "technique": "path-case", "payload": "http://t/Blocked"},
    ]))
    out = N.solve_results(p)
    assert len(out) == 2, [f.__dict__ for f in out]
    assert out[0].item == "http://t/Blocked", [f.item for f in out]
    assert out[1].item == "http://t/blocked/.."
    assert "false positive" in out[1].why.lower(), out[1].why
    assert out[0].why == "" or "false positive" not in out[0].why.lower()


def test_v2_enriched_fields():
    """v2.x enriched fields are captured."""
    tmp = tempfile.mkdtemp()
    p = _write(tmp, "nomore403.jsonl", json.dumps([
        {"status_code": 403, "technique": "default", "payload": "http://t/x"},
        {"status_code": 200, "technique": "headers", "payload": "X-Forwarded-For: 127.0.0.1",
         "likelihood": "high", "score": 90, "score_reason": "distinct body",
         "repro_curl": "curl -H 'X-Forwarded-For: 127.0.0.1' http://t/x"},
    ]))
    out = N.solve_results(p)
    assert len(out) == 1
    f = out[0]
    assert f.score == "high"
    assert "distinct body" in f.why
    assert f.curl.startswith("curl ")
    assert f.url == "http://t/x"


def test_high_likelihood_without_transition_is_kept():
    tmp = tempfile.mkdtemp()
    p = _write(tmp, "nomore403.jsonl", json.dumps([
        {"status_code": 403, "technique": "default", "payload": "http://t/x"},
        {"status_code": 403, "technique": "unicode", "payload": "http://t/%78",
         "likelihood": "HIGH"},
    ]))
    out = N.solve_results(p)
    assert len(out) == 1 and out[0].score == "HIGH"


def test_jsonl_fallback_still_parses():
    """JSONL with an explicit url per line still parses."""
    tmp = tempfile.mkdtemp()
    p = _write(tmp, "nomore403.jsonl",
               '{"url":"http://t/x","technique":"headers","status":"200","baseline":"403"}\n'
               '{"url":"http://t/y","technique":"unicode","status":"403"}\n')
    out = N.solve_results(p)
    assert len(out) == 1 and out[0].status_to == "200" and out[0].url == "http://t/x"


def test_no_bypass_returns_empty():
    tmp = tempfile.mkdtemp()
    p = _write(tmp, "nomore403.jsonl", json.dumps([
        {"status_code": 403, "technique": "default", "payload": "http://t/admin"},
        {"status_code": 404, "technique": "midpaths", "payload": "http://t/admin/."},
    ]))
    assert N.solve_results(p) == []


def test_raw_record_count_detects_degraded():
    tmp = tempfile.mkdtemp()
    empty = _write(tmp, "empty.jsonl", "")
    none_arr = _write(tmp, "arr0.jsonl", "[]")
    some = _write(tmp, "some.jsonl", json.dumps([
        {"status_code": 403, "technique": "default", "payload": "http://t/x"}]))
    assert N._raw_record_count(empty) == 0
    assert N._raw_record_count(none_arr) == 0
    assert N._raw_record_count(some) == 1


def test_warn_incomplete_payloads_lists_missing():
    tmp = tempfile.mkdtemp()
    d = Path(tmp) / "payloads"
    d.mkdir()
    (d / "httpmethods").write_text("GET\n")
    (d / "headers").write_text("X-Test: 1\n")
    missing = N._warn_incomplete_payloads(d)
    assert "simpleheaders" in missing and "useragents" in missing
    assert "httpmethods" not in missing


def test_collect_403_drops_dotext_noise():
    """Web-extension dotfile artifacts are dropped; real dotfiles are kept."""
    tmp = tempfile.mkdtemp()
    _write(tmp, "feroxbuster_t.json",
           '{"type":"response","url":"http://t/.html","status":403}\n'
           '{"type":"response","url":"http://t/.git","status":403}\n'
           '{"type":"response","url":"http://t/admin","status":403}\n')
    urls = N.collect_403_urls(tmp)
    assert "http://t/.html" not in urls, urls
    assert "http://t/.git" in urls, urls
    assert "http://t/admin" in urls, urls


def test_collect_discovered_urls_any_status():
    """The re-probe source takes every discovered URL."""
    tmp = tempfile.mkdtemp()
    _write(tmp, "feroxbuster_t.json",
           '{"type":"response","url":"http://t/pub","status":301}\n'
           '{"type":"statistics","total":5}\n'
           '{"type":"response","url":"http://t/admin","status":403}\n')
    _write(tmp, "ffuf_t.json",
           json.dumps({"results": [{"url": "http://t/uploads", "status": 301}]}))
    found = set(N.collect_discovered_urls(tmp))
    assert found == {"http://t/pub", "http://t/admin", "http://t/uploads"}, found


def test_dir_roots_normalizes_to_directories():
    roots = N._dir_roots([
        "http://t/app/modules/admin/v2/private",   # dir -> trailing slash
        "http://t/uploads/archive/2024/secret/",   # already a dir
        "http://t/index.php?a=1",                  # file -> parent dir
        "http://t/a/b/file.html",                  # file -> /a/b/
        "not a url",                               # skipped
    ])
    assert "http://t/app/modules/admin/v2/private/" in roots, roots
    assert "http://t/uploads/archive/2024/secret/" in roots
    assert "http://t/" in roots            # from index.php's parent
    assert "http://t/a/b/" in roots
    assert all(r.endswith("/") for r in roots)


def test_reprobe_403_dirs_recovers_forbidden_dir():
    """A forbidden dir logged as a 301 is recovered."""
    tmp = tempfile.mkdtemp()
    _write(tmp, "feroxbuster_t.json",
           '{"type":"response","url":"http://t/secret/","status":301}\n'
           '{"type":"response","url":"http://t/pub/","status":200}\n')

    def fake_fetch(u):
        return 403 if u == "http://t/secret/" else 200

    found = N.reprobe_403_dirs(tmp, fetch=fake_fetch)
    assert found == ["http://t/secret/"], found


def test_reprobe_403_dirs_empty_when_nothing_discovered():
    tmp = tempfile.mkdtemp()
    assert N.reprobe_403_dirs(tmp, fetch=lambda u: 403) == []


def test_prepare_safe_payloads_keeps_only_read_only_methods():
    """Safe mode keeps only read-only HTTP methods."""
    tmp = tempfile.mkdtemp()
    src = Path(tmp) / "payloads"
    src.mkdir()
    (src / "httpmethods").write_text(
        "GET\nHEAD\nOPTIONS\nTRACE\nPOST\nPUT\nDELETE\nPATCH\n"
        "MOVE\nCOPY\nLOCK\nUNCHECKOUT\nUPDATE\nVERSION-CONTROL\nLABEL\n"
        "POUET\nCONNECT\n")
    (src / "headers").write_text("X-Test: 1\n")
    dest = Path(tmp) / "safe"
    out = N.prepare_safe_payloads(src, dest)
    assert out is not None
    kept = {l.strip() for l in (dest / "httpmethods").read_text().splitlines()
            if l.strip()}
    assert kept == {"GET", "HEAD", "OPTIONS", "TRACE"}, kept
    assert (dest / "headers").is_file()  # non-method payloads copied through


def test_prepare_safe_payloads_sanitizes_read_only_source():
    """A read-only payload source is still sanitized."""
    import os
    import stat
    tmp = tempfile.mkdtemp()
    src = Path(tmp) / "payloads"
    src.mkdir()
    hm = src / "httpmethods"
    hm.write_text("GET\nHEAD\nPOST\nPUT\nDELETE\nMOVE\n")
    (src / "headers").write_text("X-Test: 1\n")
    for f in (hm, src / "headers"):
        os.chmod(f, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
    dest = Path(tmp) / "safe"
    out = N.prepare_safe_payloads(src, dest)
    assert out is not None, "read-only source must still sanitize, not fail"
    kept = {l.strip() for l in (dest / "httpmethods").read_text().splitlines()
            if l.strip()}
    assert kept == {"GET", "HEAD"}, kept


def test_prepare_safe_payloads_none_when_httpmethods_missing():
    """Returns None when there is no httpmethods file to sanitize."""
    tmp = tempfile.mkdtemp()
    src = Path(tmp) / "payloads"
    src.mkdir()
    (src / "headers").write_text("X-Test: 1\n")  # no httpmethods
    assert N.prepare_safe_payloads(src, Path(tmp) / "safe") is None


def test_v2_context_fields_captured():
    """v2 context fields are captured and surfaced."""
    tmp = tempfile.mkdtemp()
    p = _write(tmp, "nomore403.jsonl", json.dumps([
        {"status_code": 403, "technique": "default", "payload": "http://t/x"},
        {"status_code": 200, "technique": "headers",
         "payload": "X-Forwarded-For: 127.0.0.1", "likelihood": "high",
         "score_reason": "distinct body", "content_type": "text/html",
         "server": "nginx", "body_hash": "abc123"},
    ]))
    out = N.solve_results(p)
    assert len(out) == 1
    f = out[0]
    assert f.content_type == "text/html"
    assert f.server == "nginx"
    assert f.body_hash == "abc123"
    assert "ctype=text/html" in f.why and "server=nginx" in f.why
    assert "distinct body" in f.why


def test_no_status_change_is_not_a_bypass():
    tmp = tempfile.mkdtemp()
    p = _write(tmp, "nomore403.jsonl", json.dumps([
        {"status_code": 301, "technique": "default", "payload": "http://t/admin"},
        {"status_code": 301, "technique": "path-case", "payload": "http://t/Admin"},
        {"status_code": 301, "technique": "verb", "payload": "http://t/admin"},
    ]))
    assert N.solve_results(p) == [], [f.__dict__ for f in N.solve_results(p)]


def test_status_change_to_redirect_is_a_bypass():
    tmp = tempfile.mkdtemp()
    p = _write(tmp, "nomore403.jsonl", json.dumps([
        {"status_code": 403, "technique": "default", "payload": "http://t/admin"},
        {"status_code": 301, "technique": "path-case", "payload": "http://t/Admin"},
    ]))
    out = N.solve_results(p)
    assert len(out) == 1, [f.__dict__ for f in out]


if __name__ == "__main__":
    for _n in [n for n in dir() if n.startswith("test_")]:
        globals()[_n]()
        print("PASS", _n)
    print("ok")
