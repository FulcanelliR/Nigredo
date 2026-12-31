"""Tests for the apiroute parsers, scoring, and corpus building."""
import json
import tempfile
from pathlib import Path

import prima_materia.apiroute_tool as ar
from prima_materia.apiroute_tool import (
    fill_path, coagula_request, serialize_body, Resp, Baseline, summarize_baseline,
    score_response, purify_spec, dedupe_routes, coagula_corpus, apiroute_findings,
    SEED_ROUTES, SAFE_METHODS, split_by_safety, run_apiroute,
)


def test_fill_path_fills_and_defaults():
    assert fill_path("/u/{id}/r/{rid}", {"id": "7"}) == "/u/7/r/1"
    assert fill_path("/static", {}) == "/static"


def test_build_request_sets_method_url_and_ct_header():
    req = coagula_request(
        {"method": "post", "path_template": "/api/{v}/x", "param_samples": {"v": "1"},
         "content_type": "application/json", "body_skeleton": {"a": 1}},
        "https://t.example/")
    assert req["method"] == "POST"
    assert req["url"] == "https://t.example/api/1/x"
    assert req["headers"]["Content-Type"] == "application/json"


def test_serialize_body_variants():
    assert serialize_body("application/json", {"a": 1}) == b'{"a": 1}'
    assert serialize_body("application/x-www-form-urlencoded", {"a": "b"}) == b"a=b"
    assert serialize_body(None, None) is None
    assert serialize_body("text/plain", "hi") == b"hi"


def _baseline(statuses=(404,), length=20, words=3):
    return Baseline(statuses=set(statuses), median_length=length, median_words=words,
                    median_elapsed=0.0, samples=6)


def test_score_501_is_baseline_not_signal():
    # 501 is server-wide, not a route signal
    score, signal = score_response(Resp(status=501, length=20, words=3), _baseline())
    assert score == 0.0
    assert signal == "unsupported-method-501"


def test_score_405_still_a_signal_distinct_from_501():
    score, signal = score_response(Resp(status=405, length=20, words=3), _baseline())
    assert score >= 0.70
    assert "405" in signal


def test_score_auth_and_success_and_baseline_match():
    assert score_response(Resp(403, 20, 3), _baseline())[0] >= 0.85
    assert score_response(Resp(401, 20, 3), _baseline())[0] >= 0.85
    # 200 not in a 404 baseline = strong
    assert score_response(Resp(200, 999, 120), _baseline())[0] >= 0.90
    # identical-to-baseline 404 with same size = no signal
    score, signal = score_response(Resp(404, 20, 3), _baseline())
    assert score == 0.0 and signal.startswith("baseline-match")


def test_score_validation_and_status_anomaly():
    assert score_response(Resp(422, 20, 3), _baseline())[0] >= 0.55
    s, sig = score_response(Resp(418, 20, 3), _baseline())
    assert s >= 0.45 and "418" in sig


def test_score_401_to_everything_host_not_over_reported():
    # auth gateway answers 401 to everything -> baseline={401}
    b = _baseline(statuses=(401,))
    score, signal = score_response(Resp(401, 20, 3), b)
    assert score == 0.0 and signal.startswith("baseline-match"), (score, signal)
    # a 401 against a 404-baseline host is still evidence
    assert score_response(Resp(401, 20, 3), _baseline(statuses=(404,)))[0] >= 0.85
    # a body-differing 401 surfaces as a body anomaly
    s2, sig2 = score_response(Resp(401, 9999, 900), b)
    assert s2 > 0.0 and "body-anomaly" in sig2


def test_score_waf_429_503_is_non_evidence():
    # a WAF/rate-limit answer is not route evidence
    for st in (429, 503):
        score, signal = score_response(Resp(st, 20, 3), _baseline())
        assert score == 0.0 and "rate-limited" in signal, (st, score, signal)


def test_summarize_baseline_medians():
    b = summarize_baseline([Resp(404, 10, 2), Resp(404, 30, 4), Resp(500, 20, 3)])
    assert b.samples == 3
    assert 404 in b.statuses and 500 in b.statuses
    assert b.median_length == 20


def test_normalize_openapi3():
    spec = {
        "openapi": "3.0.0",
        "servers": [{"url": "https://api.example.com/v1"}],
        "paths": {
            "/users/{id}": {
                "get": {"parameters": [
                    {"name": "id", "in": "path", "required": True,
                     "schema": {"type": "integer"}}]},
                "post": {"requestBody": {"content": {"application/json": {
                    "schema": {"type": "object", "properties": {"name": {"type": "string"}}}}}}},
            }
        },
    }
    routes = purify_spec(spec, "s.json")
    paths = {(r["method"], r["path_template"]) for r in routes}
    assert ("GET", "/v1/users/{id}") in paths
    assert ("POST", "/v1/users/{id}") in paths
    post = [r for r in routes if r["method"] == "POST"][0]
    assert post["content_type"] == "application/json"
    assert post["body_skeleton"] == {"name": "string"}


def test_normalize_swagger2_basepath_and_body():
    spec = {
        "swagger": "2.0", "basePath": "/api",
        "paths": {"/login": {"post": {
            "consumes": ["application/json"],
            "parameters": [{"in": "body", "name": "b", "schema": {
                "type": "object", "properties": {"u": {"type": "string"}}}}]}}},
    }
    routes = purify_spec(spec, "s.json")
    assert routes[0]["path_template"] == "/api/login"
    assert routes[0]["content_type"] == "application/json"
    assert routes[0]["body_skeleton"] == {"u": "string"}


def test_dedupe_routes_keeps_first():
    r = dedupe_routes([
        {"method": "GET", "path_template": "/a"},
        {"method": "GET", "path_template": "/a"},
        {"method": "POST", "path_template": "/a"}])
    assert len(r) == 2


def test_seed_routes_present():
    assert len(SEED_ROUTES) >= 20
    assert all("path_template" in r and "method" in r for r in SEED_ROUTES)


def test_build_corpus_unions_spec_and_seed():
    with tempfile.TemporaryDirectory() as d:
        spec = {"openapi": "3.0.0", "paths": {"/custom/thing": {"get": {}}}}
        Path(d, "openapi.json").write_text(json.dumps(spec), encoding="utf-8")
        corpus = coagula_corpus(Path(d))
        paths = {(r["method"], r["path_template"]) for r in corpus}
        assert ("GET", "/custom/thing") in paths           # from the spec
        assert ("GET", "/api/v1/health") in paths          # from the seed
        # no duplicate (method, path)
        assert len(paths) == len(corpus)


def test_apiroute_findings_parses_and_sorts():
    with tempfile.TemporaryDirectory() as d:
        Path(d, "apiroute_t_example.jsonl").write_text(
            json.dumps({"target": "https://t", "method": "GET", "path": "/a",
                        "status": 200, "length": 10, "signal": "success-200", "score": 0.9})
            + "\n" +
            json.dumps({"target": "https://t", "method": "GET", "path": "/b",
                        "status": 403, "length": 5, "signal": "auth-required-403", "score": 0.85})
            + "\n", encoding="utf-8")
        rows = apiroute_findings(Path(d))
        assert [r["path"] for r in rows] == ["/a", "/b"]    # sorted by score desc


# Write safety: read-only by default, writes opt-in
def test_split_by_safety_partitions_methods():
    routes = [{"method": "GET"}, {"method": "get"}, {"method": "HEAD"},
              {"method": "OPTIONS"}, {"method": "POST"}, {"method": "PUT"},
              {"method": "DELETE"}, {"method": "PATCH"}, {"method": ""}]
    read_only, state_changing = split_by_safety(routes)
    assert all(r["method"].upper() in SAFE_METHODS for r in read_only)
    sc = {r["method"].upper() for r in state_changing}
    assert sc == {"POST", "PUT", "DELETE", "PATCH", ""}   # blank fails closed


def test_seed_routes_split_holds_all_writes():
    read_only, state_changing = split_by_safety(SEED_ROUTES)
    assert all(r["method"] in SAFE_METHODS for r in read_only)
    sc_methods = {r["method"] for r in state_changing}
    assert {"POST", "PUT", "DELETE", "PATCH"} <= sc_methods


class _TC:
    def __init__(self, **kw):
        self.__dict__.update(kw)


def _capture_scanned_routes(*, allow_writes=False, tc=None):
    """Run run_apiroute with scan_target stubbed out and return the replayed routes."""
    captured = {}

    async def fake_scan_target(base_url, routes, **kw):
        captured["routes"] = list(routes)
        return []

    orig_scan, orig_httpx = ar.scan_target, ar.httpx
    try:
        ar.scan_target = fake_scan_target
        ar.httpx = object()            # pretend httpx is installed
        with tempfile.TemporaryDirectory() as d:
            pool = Path(d, "urls.txt")
            pool.write_text("https://t.example/\n", encoding="utf-8")
            run_apiroute(tc or _TC(), str(pool), d, allow_writes=allow_writes)
    finally:
        ar.scan_target, ar.httpx = orig_scan, orig_httpx
    return captured.get("routes", [])


def test_run_apiroute_read_only_by_default():
    routes = _capture_scanned_routes()
    assert routes, "read-only routes should still be replayed"
    assert all(r["method"] in SAFE_METHODS for r in routes)
    assert not any(r["method"] in ("POST", "PUT", "DELETE", "PATCH") for r in routes)


def test_run_apiroute_param_opt_in_sends_writes():
    routes = _capture_scanned_routes(allow_writes=True)
    methods = {r["method"] for r in routes}
    assert {"POST", "PUT", "DELETE", "PATCH"} <= methods


def test_run_apiroute_config_flag_opt_in_sends_writes():
    routes = _capture_scanned_routes(tc=_TC(apiroute_allow_writes=True))
    assert any(r["method"] in ("POST", "PUT", "DELETE", "PATCH") for r in routes)
