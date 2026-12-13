"""Regression: the scope firewall is the tool's whole safety premise, yet nothing
tested it. These lock in the authorization rules so a refactor can't silently
open the allowlist (e.g. letting evilclient.com match *.client.com) or defeat the
broad-range expansion guard.

Run directly (`python tests/test_scope.py`) or via run_all.py.
"""
import tempfile
from pathlib import Path

from prima_materia.scope import ScopeGuard, ScopeViolation

def _guard(*rules):
    g = ScopeGuard()
    for r in rules:
        g.add_rule(r)
    return g

def _violates(g, target):
    try:
        g.check(target)
        return False
    except ScopeViolation:
        return True

def test_ip_and_cidr_membership():
    g = _guard("203.0.113.0/28")
    assert not _violates(g, "203.0.113.10")
    assert _violates(g, "203.0.113.200")
    assert _violates(g, "198.51.100.5")

def test_cidr_subset_not_superset():
    g = _guard("203.0.113.0/24")
    assert not _violates(g, "203.0.113.0/28")
    assert _violates(g, "203.0.112.0/23")

def test_wildcard_child_apex_sibling():
    g = _guard("*.client.com")
    assert not _violates(g, "app.client.com")
    assert not _violates(g, "a.b.client.com")
    assert _violates(g, "client.com")
    assert _violates(g, "evilclient.com")

def test_exact_host_case_insensitive():
    g = _guard("app.client.com")
    assert not _violates(g, "app.client.com")
    assert not _violates(g, "APP.CLIENT.COM")
    assert _violates(g, "other.client.com")

def test_empty_scope_fails_closed():
    d = Path(tempfile.mkdtemp())
    f = d / "scope.txt"
    f.write_text("# only a comment\n\n")
    raised = False
    try:
        ScopeGuard.from_file(f)
    except ValueError:
        raised = True
    assert raised, "an empty scope.txt must raise, not silently allow everything"

def test_scannable_targets_guard_trips_without_materializing():
    g = _guard("10.0.0.0/8")
    raised = False
    try:
        g.scannable_targets(max_hosts=4096)
    except ValueError:
        raised = True
    assert raised, "a broad CIDR must trip the max_hosts guard"

if __name__ == "__main__":
    for _n in list(globals()):
        if _n.startswith("test_"):
            globals()[_n]()
    print("test_scope: all passed")
