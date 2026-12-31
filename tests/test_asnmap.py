"""Tests for the asnmap keyless cores."""
from prima_materia import asnmap_tool
from prima_materia.asnmap_tool import (
    solve_iptoasn_line, imbibe_dataset, asn_for_ip, prefixes_for_asn,
    ranges_to_cidrs, netblocks_for_ips, is_cdn_asname, collapse_cdn_blocks,
)

_SAMPLE = [
    "1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET",
    "8.8.4.0\t8.8.4.255\t15169\tUS\tGOOGLE",
    "8.8.8.0\t8.8.8.255\t15169\tUS\tGOOGLE",
    "0.0.0.0\t0.255.255.255\t0\tNone\tNot routed",   # AS0 -> dropped
    "short\trow",                                      # malformed -> dropped
]


def test_parse_line_and_drop_as0_and_malformed():
    assert solve_iptoasn_line("8.8.8.0\t8.8.8.255\t15169\tUS\tGOOGLE")[2] == 15169
    assert solve_iptoasn_line("0.0.0.0\t0.255.255.255\t0\tNone\tx") is None
    assert solve_iptoasn_line("short\trow") is None


def test_ranges_to_cidrs():
    assert ranges_to_cidrs(int.from_bytes(bytes([1, 0, 0, 0]), "big"),
                           int.from_bytes(bytes([1, 0, 0, 255]), "big")) == ["1.0.0.0/24"]


def test_asn_lookup_and_prefixes():
    rows = imbibe_dataset(_SAMPLE)
    assert len(rows) == 3                      # AS0 + malformed dropped
    assert asn_for_ip("8.8.8.8", rows) == (15169, "GOOGLE")
    assert asn_for_ip("1.0.0.50", rows) == (13335, "CLOUDFLARENET")
    assert asn_for_ip("9.9.9.9", rows) is None
    assert len(prefixes_for_asn(15169, rows)) == 2


def test_netblocks_for_ips_dedupes_by_asn():
    rows = imbibe_dataset(_SAMPLE)
    blocks = netblocks_for_ips(["8.8.8.8", "8.8.4.4"], rows)   # both -> AS15169
    assert len(blocks) == 1
    assert blocks[0]["asn"] == 15169
    assert set(blocks[0]["cidrs"]) == {"8.8.8.0/24", "8.8.4.0/24"}


# CDN over-collection
def test_is_cdn_asname_pure_cdn_only():
    assert is_cdn_asname("CLOUDFLARENET")
    assert is_cdn_asname("Akamai Technologies")
    assert is_cdn_asname("FASTLY")
    # IaaS clouds are not CDN tokens
    assert not is_cdn_asname("AMAZON-02")
    assert not is_cdn_asname("GOOGLE")
    assert not is_cdn_asname("MICROSOFT-CORP-MSN-AS-BLOCK")
    assert not is_cdn_asname("ACME-CORP")


def test_collapse_cdn_blocks_flags_big_cdn_keeps_the_rest():
    big_cdn = {"asn": 13335, "as_name": "CLOUDFLARENET",
               "cidrs": ["1.1.%d.0/24" % i for i in range(100)], "seed_ip": "1.1.1.1"}
    small_client = {"asn": 64500, "as_name": "ACME-CORP",
                    "cidrs": ["203.0.113.0/24"], "seed_ip": "203.0.113.5"}
    iaas = {"asn": 16509, "as_name": "AMAZON-02",
            "cidrs": ["52.0.%d.0/24" % i for i in range(100)], "seed_ip": "52.0.0.5"}
    out, suppressed = collapse_cdn_blocks([big_cdn, small_client, iaas])
    assert suppressed == 1
    by_asn = {b["asn"]: b for b in out}
    assert by_asn[13335]["cidrs"] == [] and by_asn[13335]["cdn_suppressed"] == 100
    assert by_asn[64500]["cidrs"] == ["203.0.113.0/24"]      # client kept
    assert by_asn[16509].get("cdn_suppressed") is None        # IaaS kept, not suppressed
    assert len(by_asn[16509]["cidrs"]) == 100


def test_collapse_leaves_small_cdn_block_alone():
    # a small CDN block is left as-is
    small_cdn = {"asn": 13335, "as_name": "CLOUDFLARENET",
                 "cidrs": ["1.1.1.0/24", "1.1.2.0/24"], "seed_ip": "1.1.1.1"}
    out, suppressed = collapse_cdn_blocks([small_cdn])
    assert suppressed == 0 and out[0]["cidrs"] == ["1.1.1.0/24", "1.1.2.0/24"]


def test_cdncheck_filter_trusts_a_successful_exclude_all(monkeypatch=None):
    # cdncheck that excludes every range drops all
    import subprocess
    class _Done:
        returncode = 0
        stdout = ""      # empty output
    orig_which = asnmap_tool.shutil.which
    orig_run = asnmap_tool.subprocess.run
    asnmap_tool.shutil.which = lambda name: "/usr/bin/cdncheck"
    asnmap_tool.subprocess.run = lambda *a, **k: _Done()
    try:
        kept, used = asnmap_tool._cdncheck_filter(["104.16.0.0/13", "172.64.0.0/13"])
        assert used is True
        assert kept == []          # dropped, not the raw list re-added
    finally:
        asnmap_tool.shutil.which = orig_which
        asnmap_tool.subprocess.run = orig_run
