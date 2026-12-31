"""Tests the scope authorization and allowlist rules."""
import tempfile
from pathlib import Path

from prima_materia.limbus import ScopeGuard, ScopeViolation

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

def test_encoding_tricks_fail_closed():
    """Alternate IP encodings and unparseable IPs must be blocked."""
    g = _guard("203.0.113.0/28")
    for t in (
        "::ffff:203.0.113.10",
        "0313.0.113.10",
        "203.0.113.010",
        "3405803786",
        "2001:db8::1",
        "203.0.113.10.",
    ):
        assert _violates(g, t), f"{t} must be blocked (fail-closed), not allowed"

def test_whitespace_and_case_are_normalized():
    g = _guard("203.0.113.0/28", "app.client.com")
    assert not _violates(g, "  203.0.113.10 ")
    assert not _violates(g, " APP.CLIENT.COM ")

def test_hostname_suffix_confusion_blocked():
    """A rule suffix must only match a real subdomain boundary."""
    g = _guard("*.client.com", "app.client.com")
    assert _violates(g, "client.com.evil.com")
    assert not _violates(g, "sub.client.com")
    assert _violates(g, "app.client.com.")

if __name__ == "__main__":
    for _n in list(globals()):
        if _n.startswith("test_"):
            globals()[_n]()
    print("test_scope: all passed")
