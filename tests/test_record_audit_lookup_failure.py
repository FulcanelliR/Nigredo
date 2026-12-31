"""Tests that a failed DNS lookup is not reported as a missing record."""
import prima_materia.record_audit as ra

_MISSING_CATS = {"SPF", "DMARC", "CAA", "MTA-STS", "TLS-RPT"}


def _run_with(txt_val, caa_val):
    orig_txt, orig_caa = ra._txt, ra._caa
    ra._txt = lambda name, lifetime=3.0: txt_val
    ra._caa = lambda name, lifetime=3.0: caa_val
    try:
        return ra.audit_domain("example.com", do_dkim=False, check_axfr=False)
    finally:
        ra._txt, ra._caa = orig_txt, orig_caa


def test_failed_lookup_not_reported_as_missing():
    findings = _run_with(None, None)
    hard = [f for f in findings if f.category in _MISSING_CATS and f.severity != "INFO"]
    assert not hard, f"a failed lookup was reported as a real finding: {[f.issue for f in hard]}"
    assert any(f.severity == "INFO" for f in findings), \
        "an inconclusive check should be noted as INFO, not silently dropped"


def test_genuine_absence_still_flagged():
    findings = _run_with([], [])
    cats = {f.category for f in findings}
    assert "SPF" in cats and "DMARC" in cats and "CAA" in cats, \
        "a genuinely absent record must still be flagged (not masked by the fix)"


if __name__ == "__main__":
    for _n in list(globals()):
        if _n.startswith("test_"):
            globals()[_n]()
    print("test_record_audit_lookup_failure: all passed")
