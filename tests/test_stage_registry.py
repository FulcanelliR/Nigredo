"""Tests the stage registry consistency and run-plan validation."""
from prima_materia import stage_registry as sr


def test_registry_is_consistent():
    problems = sr.consistency_problems()
    assert problems == [], "registry drifted:\n  " + "\n  ".join(problems)


def test_default_order_is_valid():
    assert sr.validate_plan(sr.DEFAULT_ORDER) == []


def test_unknown_stage_rejected():
    problems = sr.validate_plan(["nmap", "not_a_real_stage"])
    assert any("unknown stage" in p for p in problems)


def test_duplicate_stage_rejected():
    problems = sr.validate_plan(["nmap", "nmap"])
    assert any("duplicate stage" in p for p in problems)


def test_consumer_before_producer_rejected():
    problems = sr.validate_plan(["nuclei"])
    assert any("requires 'urls'" in p for p in problems)
    assert sr.validate_plan(["host_validation", "nuclei"]) == []


def test_available_on_disk_satisfies_requirement():
    assert sr.validate_plan(["nuclei"], available=["urls"]) == []


def test_cve_chain_ordering():
    assert any("requires 'tech'" in p for p in sr.validate_plan(["cvemap"]))
    assert any("requires 'cve_ids'" in p for p in sr.validate_plan(["cache"]))
    assert sr.validate_plan(
        ["host_validation", "httpx", "cvemap", "cache"]) == []


def test_needs_inputs_union_is_scoped_to_selection():
    got = set(sr.needs_inputs_union(["buckets", "snov"]))
    assert {"domains", "company", "grayhat_api_key",
            "snov_client_id", "snov_client_secret"} <= got
    assert "github_token" not in got
    assert "dehashed_api_key" not in got


def test_active_flag_marks_client_facing_stages():
    assert sr.requires_scope("nuclei") is True
    assert sr.requires_scope("funnelweb") is True
    assert sr.requires_scope("gau") is False
    assert sr.requires_scope("cvemap") is False


def test_tech_has_several_producers():
    assert set(sr.producers_of("tech")) == {"httpx", "shodan", "funnelweb"}


def test_testssl_not_blocked_without_a_web_pool():
    assert sr.validate_plan(["nmap", "testssl"]) == []


def test_available_accepts_a_bare_string():
    assert sr.validate_plan(["nuclei"], available="urls") == []


if __name__ == "__main__":
    for _n in list(globals()):
        if _n.startswith("test_"):
            globals()[_n]()
    print("test_stage_registry: all passed")
