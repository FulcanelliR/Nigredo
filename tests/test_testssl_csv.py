"""Tests testssl CSV ingestion and the GrayHatWarfare paging loop."""
import sys
import tempfile
import json
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

_CSV = "\n".join([
    '"id","fqdn/ip","port","severity","finding","cve","cwe"',
    '"SSLv2","ex.com/1.2.3.4","443","OK","not offered","",""',
    '"SSLv3","ex.com/1.2.3.4","443","HIGH","offered","",""',
    '"cert_expirationStatus","ex.com/1.2.3.4","443","MEDIUM","expired 3 days ago","",""',
    '"cert_chain_of_trust","ex.com/1.2.3.4","443","HIGH","failed (chain incomplete)","","CWE-295"',
    '"BEAST","ex.com/1.2.3.4","443","LOW","VULNERABLE","CVE-2011-3389","CWE-20"',
])

def test_parse_testssl_csv_skips_header_and_maps_columns():
    from prima_materia import distillation as ss
    d = Path(tempfile.mkdtemp())
    p = d / "testssl_ex.com_443.csv"
    p.write_text(_CSV)
    rows = ss.solve_testssl_csv(p)
    assert len(rows) == 5, rows
    beast = [r for r in rows if r["id"] == "BEAST"][0]
    assert beast["severity"] == "LOW"
    assert beast["finding"] == "VULNERABLE"
    assert beast["cve"] == "CVE-2011-3389"
    assert beast["cwe"] == "CWE-20"

def test_iter_testssl_endpoints_from_csv():
    from prima_materia import distillation as ss
    d = Path(tempfile.mkdtemp())
    (d / "testssl_ex.com_443.csv").write_text(_CSV)
    eps = list(ss.iter_testssl_endpoints(d))
    assert len(eps) == 1
    endpoint, host, port, findings = eps[0]
    assert endpoint == "ex.com:443"
    assert host == "ex.com" and port == "443"
    assert len(findings) == 5

def test_testssl_tally_counts_only_problems():
    from prima_materia import distillation as ss
    d = Path(tempfile.mkdtemp())
    (d / "testssl_ex.com_443.csv").write_text(_CSV)
    tally = ss.testssl_tally(d)
    labels = tally.get(("ex.com", 443), {})
    assert "SSLv3" in labels
    assert "Expired Cert" in labels
    assert "Chain Trust" in labels
    assert "BEAST" in labels
    assert "SSLv2" not in labels

def test_iter_testssl_prefers_csv_over_json_and_falls_back():
    from prima_materia import distillation as ss
    d = Path(tempfile.mkdtemp())
    (d / "testssl_jhost_443.json").write_text(
        json.dumps({"scanResult": [{"id": "SSLv3", "severity": "HIGH",
                                     "finding": "offered"}]}))
    (d / "testssl_both_443.json").write_text(
        json.dumps([{"id": "A", "severity": "HIGH", "finding": "x"},
                    {"id": "B", "severity": "HIGH", "finding": "y"}]))
    (d / "testssl_both_443.csv").write_text(
        '"SSLv2","both/1.1.1.1","443","HIGH","offered","",""')
    by = {e[0]: e[3] for e in ss.iter_testssl_endpoints(d)}
    assert [f["id"] for f in by["jhost:443"]] == ["SSLv3"]
    assert [f["id"] for f in by["both:443"]] == ["SSLv2"]

def test_grayhat_offset_paging_loop():
    from prima_materia import buckets as b
    calls = []

    def fake_get(url, api_key, params, timeout, result_key):
        calls.append(dict(params))
        start = params.get("start", 0)
        per = params["limit"]
        total = 250
        n = max(0, min(per, total - start))
        return [{"i": start + j} for j in range(n)]

    orig = b._ghw_get
    b._ghw_get = fake_get
    try:
        out = b._ghw_get_all("u", "k", {"limit": 100}, 30, "files", max_pages=10)
        assert len(out) == 250
        assert [c.get("start") for c in calls] == [0, 100, 200]

        calls.clear()
        out = b._ghw_get_all("u", "k", {"limit": 100}, 30, "files", max_pages=2)
        assert len(out) == 200 and len(calls) == 2

        calls.clear()
        out = b._ghw_get_all("u", "k", {"limit": 100}, 30, "files", max_pages=1)
        assert len(out) == 100 and len(calls) == 1

        calls.clear()
        b._ghw_get_all("u", "k", {"limit": 5000}, 30, "files", max_pages=1)
        assert calls[0]["limit"] == 1000
    finally:
        b._ghw_get = orig

def test_split_testssl_findings_env_vs_issues():
    from prima_materia import distillation as ss
    leaf = [
        {"id": "SSLv2", "severity": "OK", "finding": "not offered"},
        {"id": "TLS1_2", "severity": "OK", "finding": "offered"},
        {"id": "cipherlist_STRONG_FS", "severity": "OK", "finding": "offered"},
        {"id": "TLS1_1", "severity": "LOW", "finding": "offered (deprecated)"},
        {"id": "cipher-tls1_x0a", "severity": "MEDIUM",
         "finding": "DES-CBC3-SHA ... 3DES"},
        {"id": "cert_subjectAltName", "severity": "INFO",
         "finding": "www.example.com 10.0.0.5 vault.internal api.other.com"},
        {"id": "cert_commonName", "severity": "INFO", "finding": "example.com"},
    ]
    env, issues = ss.split_testssl_findings("example.com", leaf)
    env_ids = {e["id"] for e in env}
    issue_ids = {e["id"] for e in issues}
    assert env_ids == {"SSLv2", "TLS1_2", "cipherlist_STRONG_FS", "cert_commonName"}, env_ids
    assert issue_ids == {"TLS1_1", "cipher-tls1_x0a", "cert_subjectAltName"}, issue_ids
    san = next(e for e in issues if e["id"] == "cert_subjectAltName")
    assert "10.0.0.5" in san["note"] and "private/reserved IP" in san["note"]
    assert "vault.internal" in san["note"] and "internal" in san["note"]
    assert "api.other.com" in san["note"] and "different domain" in san["note"]
    assert "www.example.com" not in san["note"]

def test_name_disclosure_cases():
    from prima_materia import distillation as ss
    assert "private/reserved IP" in ss._name_disclosure("192.168.1.1", "example.com")
    assert "private/reserved IP" in ss._name_disclosure("127.0.0.1", "example.com")
    assert "internal/private-cloud" in ss._name_disclosure("host.internal.cloudapp.net", "example.com")
    assert "internal/private-cloud" in ss._name_disclosure("db.svc.cluster.local", "example.com")
    assert "different domain" in ss._name_disclosure("foo.other.com", "example.com")
    assert ss._name_disclosure("www.example.com", "example.com") == ""
    assert ss._name_disclosure("*.example.com", "example.com") == ""
    assert ss._name_disclosure("8.8.8.8", "example.com") == ""
    assert ss._name_disclosure("1.1.1.1", "example.com") == ""
    assert ss._registrable("www.example.co.uk") == "example.co.uk"
    assert ss._registrable("example.co.uk") == "example.co.uk"
    assert ss._name_disclosure("www.example.co.uk", "example.co.uk") == ""
    assert "different domain" in ss._name_disclosure("bar.co.uk", "foo.co.uk")
    assert ss._registrable("a.b.example.com") == "example.com"


if __name__ == "__main__":
    for _n in [n for n in dir() if n.startswith("test_")]:
        globals()[_n]()
        print("PASS", _n)
    print("ok")
