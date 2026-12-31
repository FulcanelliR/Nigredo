"""Tests for the dnsrecon_tool modern-records type list and renderer."""
from prima_materia import dnsrecon_tool as dr


def test_modern_types_exclude_obsolete_and_include_rising():
    t = set(dr._MODERN_EXTRA_TYPES)
    # modern types present
    for want in ("HTTPS", "SVCB", "SSHFP", "CAA", "NAPTR", "ZONEMD", "DS"):
        assert want in t, want
    # obsolete / already-covered types not swept
    for bad in ("A6", "NXT", "SIG", "KEY", "MD", "MF", "DLV", "SPF",
                "TLSA", "SMIMEA", "OPENPGPKEY",
                "A", "AAAA", "MX", "TXT", "NS", "SOA", "SRV", "DNSKEY"):
        assert bad not in t, bad
    assert len(t) == len(dr._MODERN_EXTRA_TYPES)      # no duplicates


def test_render_modern_records_groups_and_counts():
    assert dr.render_modern_records([]) == ""
    recs = [{"type": "HTTPS", "name": "x", "data": "1 . alpn=h2"},
            {"type": "SSHFP", "name": "x", "data": "1 1 abcd"},
            {"type": "HTTPS", "name": "x", "data": "2 . alpn=h3"}]
    out = dr.render_modern_records(recs)
    assert "[HTTPS]  (2)" in out and "[SSHFP]  (1)" in out
    assert "alpn=h2" in out and "alpn=h3" in out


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
