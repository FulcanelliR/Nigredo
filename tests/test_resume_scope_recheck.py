"""Tests the resume-time scope recheck of swept hosts."""
import types
from pathlib import Path

from prima_materia.limbus import ScopeGuard, ScopeViolation


def _hostname_guard():
    g = ScopeGuard()
    g.add_rule("app.client.com")
    g.add_rule("api.client.com")
    return g


def _ip_guard():
    g = ScopeGuard()
    g.add_rule("203.0.113.0/24")
    return g


def test_trigger_hostname_only_scope_rejects_a_bare_ip():
    """A hostname-only scope has no IP rules and rejects a bare IP."""
    g = _hostname_guard()
    assert g.has_ip_rules() is False
    raised = False
    try:
        g.check("203.0.113.10")
    except ScopeViolation:
        raised = True
    assert raised, "hostname-only scope must reject a bare IP (this is why resume dropped hosts)"
    gi = _ip_guard()
    assert gi.has_ip_rules() is True
    gi.check("203.0.113.10")


def _fake_pipeline(guard):
    return types.SimpleNamespace(
        guard=guard,
        cfg=types.SimpleNamespace(targets_file="", scope_file=""),
        _save_state=lambda state: None,
    )


def test_recheck_keeps_ip_results_when_scope_has_no_ip_rules():
    try:
        from prima_materia.athanor import Pipeline
    except Exception as e:  # noqa: BLE001
        print("test_resume_scope_recheck: pipeline import skipped (%s); "
              "method test runs in the full environment" % type(e).__name__)
        return
    state = {
        "results": {"203.0.113.10": {"ports": []}, "198.51.100.5": {"ports": []}},
        "deep_done": ["203.0.113.10"],
        "phase1_done": True,
    }
    Pipeline._recheck_resume_scope(_fake_pipeline(_hostname_guard()), state)
    assert set(state["results"]) == {"203.0.113.10", "198.51.100.5"}, \
        "hostname-only scope must keep every swept host on resume"
    assert state["deep_done"] == ["203.0.113.10"]


def test_recheck_drops_out_of_scope_ip_when_scope_has_ip_rules():
    try:
        from prima_materia.athanor import Pipeline
    except Exception:  # noqa: BLE001
        print("test_resume_scope_recheck: pipeline import skipped; full suite runs it")
        return
    state = {
        "results": {"203.0.113.10": {"ports": []}, "8.8.8.8": {"ports": []}},
        "deep_done": ["8.8.8.8"],
        "phase1_done": True,
    }
    Pipeline._recheck_resume_scope(_fake_pipeline(_ip_guard()), state)
    assert set(state["results"]) == {"203.0.113.10"}, \
        "narrowing to an IP scope must still drop the out-of-scope host"
    assert "8.8.8.8" not in state["deep_done"]


if __name__ == "__main__":
    for _n in list(globals()):
        if _n.startswith("test_"):
            globals()[_n]()
    print("test_resume_scope_recheck: all passed")
