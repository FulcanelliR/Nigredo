"""Tests for GrayHatWarfare cost-safety: keyword derivation and credit capping."""
import tempfile
from pathlib import Path

from prima_materia import buckets
from prima_materia.buckets import _is_ip_or_magic_dns
from prima_materia.tally import CreditLedger


def _tmp():
    d = Path(tempfile.mkdtemp())
    return d, str(d / "commands.log")


def test_is_ip_or_magic_dns():
    assert _is_ip_or_magic_dns("172.17.0.2")
    assert _is_ip_or_magic_dns("10.0.0.1")
    assert _is_ip_or_magic_dns("172-17-0-2.nip.io")
    assert _is_ip_or_magic_dns("app.127.0.0.1.sslip.io")
    assert _is_ip_or_magic_dns("box.local")
    assert not _is_ip_or_magic_dns("example.com")
    assert not _is_ip_or_magic_dns("sub.acme.co.uk")
    assert not _is_ip_or_magic_dns("")


def test_ip_target_without_company_spends_nothing():
    d, log = _tmp()
    start = buckets._ghw_call_count
    out = buckets.transmute("172.17.0.2", d, log, company="", api_key="x", ledger=None)
    assert out is None                              # skipped, nothing to search
    assert buckets._ghw_call_count == start         # zero GrayHat calls


def test_ip_target_does_not_derive_octet_keywords(monkeypatch=None):
    d, log = _tmp()

    def fake_buckets(api_key, k, max_pages=1):
        buckets._count_call()
        return [{"url": "http://%s.s3.amazonaws.com" % k, "type": "bucket", "fileCount": 0}]

    orig_b, orig_f, orig_r = (buckets.search_buckets, buckets.search_files,
                              buckets.divine_files_regex)
    buckets.search_buckets = fake_buckets
    buckets.search_files = lambda *a, **k: []
    buckets.divine_files_regex = lambda *a, **k: []
    try:
        buckets.transmute("172.17.0.2", d, log, company="AcmeCorp", api_key="x", ledger=None)
    finally:
        buckets.search_buckets, buckets.search_files, buckets.divine_files_regex = \
            orig_b, orig_f, orig_r
    logged = Path(log).read_text()
    assert "acmecorp" in logged            # the real keyword survived
    assert "172.17.0.2" not in logged      # the junk IP did not become a keyword


def test_credit_gate_stops_at_cap_not_a_whole_pass_over():
    d, log = _tmp()
    ledger = CreditLedger(d, caps={"grayhat": 2}, policy="decline")

    def fake_buckets(api_key, k, max_pages=1):
        buckets._count_call()              # one credit per keyword query
        return [{"url": "http://%s.s3.amazonaws.com" % k, "type": "bucket", "fileCount": 0}]

    orig_b, orig_f, orig_r = (buckets.search_buckets, buckets.search_files,
                              buckets.divine_files_regex)
    buckets.search_buckets = fake_buckets
    buckets.search_files = lambda *a, **k: (buckets._count_call(), [])[1]
    buckets.divine_files_regex = lambda *a, **k: (buckets._count_call(), [])[1]
    start = buckets._ghw_call_count
    try:
        # example.com + example + acme + 2 harvested-style = 5 keywords, cap 2.
        buckets.transmute("example.com", d, log, company="acme", api_key="x",
                        ledger=ledger, tier="low")
    finally:
        buckets.search_buckets, buckets.search_files, buckets.divine_files_regex = \
            orig_b, orig_f, orig_r
    spent = buckets._ghw_call_count - start
    assert spent <= 2, f"capped pass overshot: spent {spent} GrayHat calls vs cap 2"


if __name__ == "__main__":
    for _n in list(globals()):
        if _n.startswith("test_"):
            globals()[_n]()
    print("test_buckets_cost_safety: all passed")
