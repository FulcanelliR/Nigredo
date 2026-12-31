"""Unit tests for the record_audit analyzers."""
import base64

from prima_materia import record_audit as ra


# tiny DER encoder
def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag: int, val: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(val)) + val


def _rsa_spki_b64(modulus_bits: int) -> str:
    """base64 DER SubjectPublicKeyInfo for an RSA key of exactly modulus_bits."""
    modulus = (1 << (modulus_bits - 1)) | 1          # exact bit length, odd
    mod_bytes = modulus.to_bytes((modulus_bits + 7) // 8, "big")
    if mod_bytes[0] & 0x80:                           # keep the INTEGER positive
        mod_bytes = b"\x00" + mod_bytes
    rsa_pub = _tlv(0x30, _tlv(0x02, mod_bytes) + _tlv(0x02, (65537).to_bytes(3, "big")))
    bitstr = _tlv(0x03, b"\x00" + rsa_pub)
    algid = _tlv(0x30, bytes.fromhex("06092a864886f70d0101010500"))  # rsaEncryption + NULL
    return base64.b64encode(_tlv(0x30, algid + bitstr)).decode()


def _cats(findings):
    return [(f.category, f.severity) for f in findings]


# DKIM key size
def test_dkim_key_bits_reads_exact_size():
    assert ra.dkim_key_bits(_rsa_spki_b64(1024)) == 1024
    assert ra.dkim_key_bits(_rsa_spki_b64(2048)) == 2048
    assert ra.dkim_key_bits(_rsa_spki_b64(512)) == 512


def test_dkim_key_bits_handles_garbage():
    assert ra.dkim_key_bits("") is None
    assert ra.dkim_key_bits("not-base64-!!!") is None


def test_dkim_weak_key_high():
    rec = f"v=DKIM1; k=rsa; p={_rsa_spki_b64(512)}"
    f = ra.analyze_dkim_record("x.com", rec, "default")
    assert any(x.severity == "HIGH" and "512" in x.issue for x in f)


def test_dkim_1024_is_low_warning():
    rec = f"v=DKIM1; k=rsa; p={_rsa_spki_b64(1024)}"
    f = ra.analyze_dkim_record("x.com", rec)
    assert any(x.severity == "LOW" and "1024" in x.issue for x in f)


def test_dkim_2048_is_clean():
    rec = f"v=DKIM1; k=rsa; p={_rsa_spki_b64(2048)}"
    assert ra.analyze_dkim_record("x.com", rec) == []


def test_dkim_revoked_and_testmode():
    assert any(x.issue.startswith("DKIM key is revoked")
               for x in ra.analyze_dkim_record("x.com", "v=DKIM1; k=rsa; p="))
    rec = f"v=DKIM1; t=y; p={_rsa_spki_b64(2048)}"
    assert any("test mode" in x.issue for x in ra.analyze_dkim_record("x.com", rec))


# SPF
def test_spf_missing_is_high():
    assert _cats(ra.analyze_spf("", "x.com")) == [("SPF", "HIGH")]


def test_spf_plus_all_and_bare_all_high():
    assert any(s == "HIGH" for _, s in _cats(ra.analyze_spf("v=spf1 +all", "x.com")))
    assert any(s == "HIGH" for _, s in _cats(ra.analyze_spf("v=spf1 all", "x.com")))


def test_spf_neutral_medium_and_hardfail_clean():
    assert any(s == "MEDIUM" for _, s in _cats(ra.analyze_spf("v=spf1 ?all", "x.com")))
    assert ra.analyze_spf("v=spf1 include:_spf.example.com -all", "x.com") == []


def test_spf_softfail_is_info_only():
    f = ra.analyze_spf("v=spf1 include:a.com ~all", "x.com")
    assert [s for _, s in _cats(f)] == ["INFO"]


def test_spf_too_many_lookups():
    rec = "v=spf1 " + " ".join(f"include:h{i}.com" for i in range(11)) + " -all"
    assert any("lookups" in x.issue and x.severity == "HIGH"
               for x in ra.analyze_spf(rec, "x.com"))


def test_spf_ptr_and_multiple_records():
    assert any("ptr" in x.issue for x in ra.analyze_spf("v=spf1 ptr -all", "x.com"))
    assert any("records" in x.issue and x.severity == "HIGH"
               for x in ra.analyze_spf("v=spf1 -all", "x.com", record_count=2))


# DMARC
def test_dmarc_missing_high():
    assert _cats(ra.analyze_dmarc("", "x.com")) == [("DMARC", "HIGH")]


def test_dmarc_p_none_medium():
    assert any(x.severity == "MEDIUM" and "p=none" in x.issue
               for x in ra.analyze_dmarc("v=DMARC1; p=none; rua=mailto:a@x.com", "x.com"))


def test_dmarc_no_policy_is_high():
    assert any(x.severity == "HIGH" for x in ra.analyze_dmarc("v=DMARC1; rua=mailto:a@x.com", "x.com"))


def test_dmarc_sp_none_flagged():
    f = ra.analyze_dmarc("v=DMARC1; p=reject; sp=none; rua=mailto:a@x.com", "x.com")
    assert any("subdomains" in x.issue for x in f)


def test_dmarc_no_rua_and_pct():
    assert any("rua" in x.issue for x in ra.analyze_dmarc("v=DMARC1; p=reject", "x.com"))
    assert any("pct" in x.issue for x in ra.analyze_dmarc("v=DMARC1; p=reject; pct=50; rua=mailto:a@x.com", "x.com"))


def test_dmarc_reject_with_rua_clean():
    assert ra.analyze_dmarc("v=DMARC1; p=reject; rua=mailto:a@x.com", "x.com") == []


# DNSSEC / CAA / MTA-STS / TLS-RPT / AXFR
def test_simple_presence_checks():
    assert ra.analyze_dnssec(True) == [] and ra.analyze_dnssec(False)
    assert ra.analyze_caa(["0 issue \"letsencrypt.org\""]) == [] and ra.analyze_caa([])
    assert ra.analyze_mta_sts("v=STSv1; id=1") == [] and ra.analyze_mta_sts("")
    assert ra.analyze_tls_rpt("v=TLSRPTv1; rua=mailto:a@x.com") == [] and ra.analyze_tls_rpt("")
    assert ra.analyze_axfr(False) == []
    assert ra.analyze_axfr(True)[0].severity == "HIGH"


def test_dnssec_tristate_unknown_is_no_finding():
    assert ra.analyze_dnssec(True) == []
    assert ra.analyze_dnssec(None) == []
    low = ra.analyze_dnssec(False, "x.com")
    assert len(low) == 1 and low[0].severity == "LOW"


# sort
def test_sort_findings_most_severe_first():
    f = ra.analyze_dmarc("", "x.com") + ra.analyze_tls_rpt("", "x.com") + ra.analyze_dnssec(False, "x.com")
    order = [x.severity for x in ra.sort_findings(f)]
    assert order == sorted(order, key=lambda s: ra._SEV_RANK[s])
    assert order[0] == "HIGH"


# DANE / TLSA
def test_dane_absent_noted_only_under_dnssec():
    assert _cats(ra.analyze_dane({"mx.x": []}, True, "x")) == [("DANE", "INFO")]
    assert ra.analyze_dane({"mx.x": []}, False, "x") == []
    assert ra.analyze_dane({"mx.x": []}, None, "x") == []


def test_dane_tlsa_without_dnssec_is_ineffective():
    out = ra.analyze_dane({"mx.x": ["3 1 1 abcd"]}, False, "x")
    assert ("DANE", "MEDIUM") in _cats(out)


def test_dane_pkix_usage_on_smtp_flagged():
    assert any(f.severity == "LOW" for f in ra.analyze_dane({"mx.x": ["1 1 1 ab"]}, True, "x"))
    assert all(f.severity != "LOW" for f in ra.analyze_dane({"mx.x": ["3 1 1 ab"]}, True, "x"))


# BIMI
def test_bimi_absent_is_not_flagged():
    assert ra.analyze_bimi("", "reject", "x") == []


def test_bimi_published_without_enforced_dmarc_is_inert():
    out = ra.analyze_bimi("v=BIMI1; l=https://x/logo.svg", "none", "x")
    assert ("BIMI", "LOW") in _cats(out)
    assert ra.analyze_bimi("v=BIMI1; l=https://x/logo.svg", "reject", "x") == []


def test_bimi_non_https_logo_and_explicit_decline():
    assert any("not HTTPS" in f.issue for f in
               ra.analyze_bimi("v=BIMI1; l=http://x/logo.svg", "reject", "x"))
    assert _cats(ra.analyze_bimi("v=BIMI1; l=; a=;", "reject", "x")) == [("BIMI", "INFO")]


# DKIM SHA-1 hash
def test_dkim_sha1_only_hash_flagged():
    key = _rsa_spki_b64(2048)
    assert any("SHA-1" in f.issue for f in
               ra.analyze_dkim_record("x", f"v=DKIM1; h=sha1; p={key}"))
    assert not any("SHA-1" in f.issue for f in
                   ra.analyze_dkim_record("x", f"v=DKIM1; h=sha256:sha1; p={key}"))


if __name__ == "__main__":
    import sys
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    failed = 0
    for fn in fns:
        try:
            fn()
            print(f"ok   {fn.__name__}")
        except AssertionError as e:
            failed += 1
            print(f"FAIL {fn.__name__}: {e}")
    print(f"\n{len(fns) - failed}/{len(fns)} passed")
    sys.exit(1 if failed else 0)
