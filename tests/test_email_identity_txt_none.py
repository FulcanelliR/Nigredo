"""Tests that one failed DNS lookup does not wipe the other SPF/DMARC result."""
import tempfile
from pathlib import Path

import prima_materia.email_identity as ei
import prima_materia.record_audit as ra

DMARC = "v=DMARC1; p=reject; rua=mailto:dmarc@client.com"
SPF = "v=spf1 include:_spf.google.com -all"


def _run(txt_fn, mx=None):
    ra_orig, mx_orig = ra._txt, ei._mx_hosts
    ra._txt = txt_fn
    ei._mx_hosts = lambda domain, lifetime=3.0: (mx or [])
    try:
        with tempfile.TemporaryDirectory() as d:
            return ei.run_email_identity("client.com", Path(d), do_identity=False)
    finally:
        ra._txt, ei._mx_hosts = ra_orig, mx_orig


def test_spf_timeout_preserves_readable_dmarc():
    # SPF lookup fails (None); DMARC lookup succeeds.
    def txt(name, lifetime=3.0):
        return None if not name.startswith("_dmarc.") else [DMARC]
    res = _run(txt)
    expect = ei.spoofability_scorecard("", 0, DMARC, False)
    wiped = ei.spoofability_scorecard("", 0, "", False)
    assert res["spoofability"] == expect, "readable DMARC must survive an SPF lookup failure"
    assert res["spoofability"] != wiped, "the both-empty (bug) result must not be produced"


def test_dmarc_timeout_preserves_readable_spf():
    # DMARC lookup fails (None); SPF lookup succeeds.
    def txt(name, lifetime=3.0):
        return None if name.startswith("_dmarc.") else [SPF]
    res = _run(txt)
    expect = ei.spoofability_scorecard(SPF, 1, "", False)
    wiped = ei.spoofability_scorecard("", 0, "", False)
    assert res["spoofability"] == expect, "readable SPF must survive a DMARC lookup failure"
    assert res["spoofability"] != wiped


def test_both_none_does_not_raise():
    res = _run(lambda name, lifetime=3.0: None)
    assert res["spoofability"] == ei.spoofability_scorecard("", 0, "", False)


if __name__ == "__main__":
    for _n in list(globals()):
        if _n.startswith("test_"):
            globals()[_n]()
    print("test_email_identity_txt_none: all passed")
