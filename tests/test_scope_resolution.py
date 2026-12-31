"""Tests the resolve-then-scope layer that drops CDN-fronted hosts."""
import sys
import types
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import prima_materia.athanor as P
from prima_materia.limbus import ScopeGuard


def _guard(*rules):
    g = ScopeGuard()
    for r in rules:
        g.add_rule(r)
    return g


def _run(scope_rules, targets, resolv, dry_run=False):
    """Call _drop_cdn_fronted with a mocked DNS map (name -> [ips])."""
    orig = P._dig_ipv4
    P._dig_ipv4 = lambda name, log=None: resolv.get(name, [])
    stub = types.SimpleNamespace(
        dry_run=dry_run,
        guard=_guard(*scope_rules),
        runner=types.SimpleNamespace(command_log=None),
    )
    try:
        return P.Pipeline._drop_cdn_fronted(stub, list(targets))
    finally:
        P._dig_ipv4 = orig


IP_SCOPE = ["203.0.113.0/28"]


def test_entirely_out_of_scope_name_is_dropped():
    assert _run(IP_SCOPE, ["web.x"], {"web.x": ["198.51.100.9"]}) == []


def test_in_scope_name_is_kept():
    assert _run(IP_SCOPE, ["web.x"], {"web.x": ["203.0.113.5"]}) == ["web.x"]


def test_unresolvable_name_is_kept_for_nmap():
    assert _run(IP_SCOPE, ["web.x"], {"web.x": []}) == ["web.x"]


def test_hostname_only_scope_cannot_judge_so_keeps():
    assert _run(["*.client.com"], ["web.x"], {"web.x": ["198.51.100.9"]}) == ["web.x"]


def test_dry_run_does_not_resolve_or_drop():
    assert _run(IP_SCOPE, ["web.x"], {"web.x": ["198.51.100.9"]}, dry_run=True) == ["web.x"]


def test_literal_ip_target_is_not_resolved():
    assert _run(IP_SCOPE, ["203.0.113.5"], {}) == ["203.0.113.5"]


def test_mixed_resolution_is_kept_KNOWN_EDGE():
    """A name resolving to both in-scope and out-of-scope IPs is kept."""
    kept = _run(IP_SCOPE, ["web.x"], {"web.x": ["203.0.113.5", "198.51.100.9"]})
    assert kept == ["web.x"]


if __name__ == "__main__":
    for _n in [n for n in dir() if n.startswith("test_")]:
        globals()[_n]()
        print("PASS", _n)
    print("ok")
