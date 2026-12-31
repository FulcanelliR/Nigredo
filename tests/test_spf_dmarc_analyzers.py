"""Tests the SPF and DMARC analyzers."""
from prima_materia.record_audit import analyze_spf, analyze_dmarc


def _issues(findings):
    return " || ".join(f.issue.lower() for f in findings)


def test_name_ending_in_all_is_not_false_plus_all():
    f = analyze_spf("v=spf1 include:mail.club.football -all", "x")
    assert "+all" not in _issues(f), "a name ending in 'all' must not read as +all"
    assert "no 'all'" not in _issues(f)


def test_real_plus_all_still_flagged():
    assert "+all" in _issues(analyze_spf("v=spf1 +all", "x"))
    assert "+all" in _issues(analyze_spf("v=spf1 all", "x"))


def test_redirect_is_not_no_all():
    f = analyze_spf("v=spf1 redirect=_spf.google.com", "x")
    assert "no 'all'" not in _issues(f), "redirect= delegates the all decision"


def test_dash_all_is_clean():
    f = analyze_spf("v=spf1 a mx -all", "x")
    assert all("all" not in f_.issue.lower() for f_ in f)


def test_slash_cidr_terms_count_as_lookups():
    rec = "v=spf1 " + " ".join(["mx/24"] * 11) + " -all"
    assert "10" in _issues(analyze_spf(rec, "x")), "mx/24 terms must count toward the limit"


def test_two_dmarc_records_flagged():
    f = analyze_dmarc("v=DMARC1; p=reject", "x", record_count=2)
    assert "2 dmarc records" in _issues(f)


def test_invalid_dmarc_policy_flagged():
    f = analyze_dmarc("v=DMARC1; p=rejct", "x")
    assert "not a valid policy" in _issues(f)


def test_valid_dmarc_policy_not_flagged_as_invalid():
    f = analyze_dmarc("v=DMARC1; p=reject; rua=mailto:a@x", "x")
    assert "not a valid policy" not in _issues(f)
    assert "no p=" not in _issues(f)


if __name__ == "__main__":
    for _n in list(globals()):
        if _n.startswith("test_"):
            globals()[_n]()
    print("test_spf_dmarc_analyzers: all passed")
