"""Hermetic tests for apispec pure cores. No network."""
import csv
import tempfile
from pathlib import Path

from prima_materia.apispec_tool import _looks_like_spec, apispec_findings


def test_looks_like_spec():
    assert _looks_like_spec({"openapi": "3.0.1", "paths": {}}) is True
    assert _looks_like_spec({"swagger": "2.0", "paths": {}}) is True
    assert _looks_like_spec({"openapi": "3.0.0"}) is False       # no paths
    assert _looks_like_spec({"paths": {}}) is False              # no version marker
    assert _looks_like_spec("not a dict") is False


def test_apispec_findings_parse():
    with tempfile.TemporaryDirectory() as d:
        with open(Path(d, "apispec_endpoints.csv"), "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["origin", "spec_path", "method", "endpoint", "path_params", "content_type"])
            w.writerow(["https://a.example", "/openapi.json", "GET", "/api/v1/users", "", ""])
            w.writerow(["https://a.example", "/openapi.json", "POST", "/api/v1/users", "", "application/json"])
        rows = apispec_findings(Path(d))
        assert len(rows) == 2
        assert rows[0]["endpoint"] == "/api/v1/users"
        assert rows[1]["content_type"] == "application/json"
