"""Tests for graphql pure cores."""
import csv
import json
import tempfile
from pathlib import Path

from prima_materia.graphql_tool import solve_introspection, graphql_findings


def test_parse_introspection_summary():
    payload = json.dumps({"data": {"__schema": {
        "queryType": {"name": "Query"},
        "mutationType": {"name": "Mutation"},
        "subscriptionType": None,
        "types": [{"name": "User", "kind": "OBJECT"},
                  {"name": "Query", "kind": "OBJECT"},
                  {"name": "__Type", "kind": "OBJECT"}]}}})
    s = solve_introspection(payload)
    assert s["introspection_enabled"] is True
    assert s["query_type"] == "Query"
    assert s["mutation_type"] == "Mutation"
    assert s["subscription_type"] == ""
    assert s["type_count"] == 2                 # __Type (internal) excluded
    assert "User" in s["types"] and "__Type" not in s["types"]


def test_parse_introspection_non_graphql_and_bad():
    assert solve_introspection(json.dumps({"data": {"users": []}})) is None
    assert solve_introspection("<html>not json</html>") is None
    assert solve_introspection(json.dumps({"errors": [{"message": "nope"}]})) is None


def test_graphql_findings_parse():
    with tempfile.TemporaryDirectory() as d:
        with open(Path(d, "graphql_endpoints.csv"), "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["origin", "path", "introspection_open", "type_count",
                        "query_type", "mutation_type", "subscription_type"])
            w.writerow(["https://a.example", "/graphql", "yes", "42", "Query", "Mutation", ""])
        rows = graphql_findings(Path(d))
        assert len(rows) == 1
        assert rows[0]["type_count"] == "42"
        assert rows[0]["path"] == "/graphql"
