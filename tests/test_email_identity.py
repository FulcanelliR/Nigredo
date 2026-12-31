"""Tests for the mail provider table, spoofability grader, and SPF/DMARC parsers."""
from prima_materia.email_identity import (
    identify_mail_provider, spoofability_scorecard, _spf_includes,
    _dmarc_rua_hosts, _spf_qualifier, _dmarc_policy,
)


def test_mail_provider_google():
    r = identify_mail_provider(["aspmx.l.google.com"], ["_spf.google.com"], [], [])
    assert r["primary"] == "Google Workspace"
    assert r["corroborated"] is True            # MX + SPF agree


def test_mail_provider_m365_with_proofpoint_backend():
    r = identify_mail_provider(
        ["example-com.mail.protection.outlook.com"],
        ["spf-0001.pphosted.com"], [], [])
    assert r["primary"].startswith("Microsoft 365")
    assert r["spf_backend"] == "Proofpoint"     # gateway in front of a backend


def test_mail_provider_unknown():
    r = identify_mail_provider(["mx.someisp.example"], [], [], [])
    assert r["primary"] == "unknown"
    assert r["evidence"]["mx"] == ["mx.someisp.example"]


def test_spf_include_and_rua_parsers():
    spf = "v=spf1 include:_spf.google.com include:spf.protection.outlook.com ~all"
    assert _spf_includes(spf) == ["_spf.google.com", "spf.protection.outlook.com"]
    assert _spf_qualifier(spf) == "~"
    dmarc = "v=DMARC1; p=reject; rua=mailto:dmarc@ag.example.com,mailto:x@mon.example.net"
    assert _dmarc_rua_hosts(dmarc) == ["ag.example.com", "mon.example.net"]
    assert _dmarc_policy(dmarc) == "reject"


def test_spoofability_best_case_A():
    sc = spoofability_scorecard("v=spf1 include:_spf.google.com -all", 1,
                                "v=DMARC1; p=reject", True)
    assert sc["grade"] == "A"
    assert sc["score"] >= 90


def test_spoofability_worst_case_F():
    sc = spoofability_scorecard("", 0, "", False)
    assert sc["grade"] == "F"


def test_spoofability_dmarc_none_caps_at_D():
    sc = spoofability_scorecard("v=spf1 -all", 1, "v=DMARC1; p=none", True)
    assert sc["grade"] == "D"
    assert any("capped at D" in r for r in sc["reasons"])


def test_spoofability_quarantine_not_capped():
    sc = spoofability_scorecard("v=spf1 ~all", 1, "v=DMARC1; p=quarantine", True)
    assert sc["grade"] in ("B", "C")            # enforced, not capped to D
    assert sc["policy"] == "quarantine"
