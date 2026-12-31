"""Tests for per-target extension selection."""
from prima_materia import ext_select

FALLBACK = "php,html,txt,asp,aspx,jsp,json"

def _idx(url_blobs):
    """Build an index from (url, 'webserver tech') pairs."""
    index = {}
    for url, blob in url_blobs:
        host, hostport = ext_select._keys(url)
        if hostport and hostport not in index:
            index[hostport] = blob.lower()
        if host:
            index[host] = (index.get(host, "") + " " + blob.lower()).strip()
    return index

def test_iis_drops_php_and_jsp():
    idx = _idx([("https://site.example:443", "Microsoft-IIS/10.0 ASP.NET")])
    exts = ext_select.select_extensions("https://site.example", idx, FALLBACK)
    s = set(exts.split(","))
    assert "aspx" in s and "asp" in s
    assert "php" not in s and "jsp" not in s

def test_php_drops_asp():
    idx = _idx([("http://blog.example:80", "Apache PHP WordPress")])
    exts = ext_select.select_extensions("http://blog.example", idx, FALLBACK)
    s = set(exts.split(","))
    assert "php" in s
    assert "asp" not in s and "aspx" not in s and "jsp" not in s

def test_java_tomcat():
    idx = _idx([("https://app.example:8443", "Apache-Coyote/1.1 Apache Tomcat")])
    exts = ext_select.select_extensions("https://app.example:8443", idx, FALLBACK)
    s = set(exts.split(","))
    assert "jsp" in s
    assert "php" not in s and "aspx" not in s

def test_unknown_host_falls_back():
    assert ext_select.select_extensions("http://nope.example", {}, FALLBACK) == FALLBACK

def test_ambiguous_stack_falls_back():
    idx = _idx([("https://mix.example:443", "Microsoft-IIS/10.0 ASP.NET PHP")])
    assert ext_select.select_extensions("https://mix.example", idx, FALLBACK) == FALLBACK

def test_javascript_is_not_java():
    idx = _idx([("http://spa.example:80", "nginx JavaScript")])
    out = ext_select.select_extensions("http://spa.example", idx, FALLBACK)
    assert out == FALLBACK
    assert "jsp" not in set(out.split(",")) or out == FALLBACK

def test_per_port_separation():
    idx = _idx([
        ("https://dual.example:443", "Microsoft-IIS/10.0 ASP.NET"),
        ("http://dual.example:8080", "Apache Tomcat"),
    ])
    s443 = set(ext_select.select_extensions("https://dual.example:443", idx, FALLBACK).split(","))
    s8080 = set(ext_select.select_extensions("http://dual.example:8080", idx, FALLBACK).split(","))
    assert "aspx" in s443 and "jsp" not in s443
    assert "jsp" in s8080 and "aspx" not in s8080

def _product(url, blobs):
    return ext_select._product_for(url, _idx(blobs))

def test_product_detection_specific_first():
    p = _product("http://blog.example", [("http://blog.example:80", "Apache WordPress PHP")])
    assert p and p[0] == "wordpress"
    p = _product("http://app.example", [("http://app.example:80", "Apache-Coyote/1.1")])
    assert p and p[0] == "tomcat"
    p = _product("http://edge.example", [("http://edge.example:80", "nginx")])
    assert p and p[0] == "nginx"
    assert _product("http://x.example", [("http://x.example:80", "SomeRandomServer/9")]) is None

def test_select_wordlist_falls_back_without_seclists():
    orig = ext_select._resolve_seclists
    ext_select._resolve_seclists = lambda cand: ""
    try:
        idx = _idx([("https://iis.example:443", "Microsoft-IIS/10.0 ASP.NET")])
        assert ext_select.select_wordlist("https://iis.example", idx, "RAFT") == "RAFT"
        idx = _idx([("http://l.example:80", "Laravel PHP")])
        assert ext_select.select_wordlist("http://l.example", idx, "RAFT") == "RAFT"
        assert ext_select.select_wordlist("http://none.example", {}, "RAFT") == "RAFT"
    finally:
        ext_select._resolve_seclists = orig

def test_highvalue_bundle():
    import tempfile
    from pathlib import Path
    d = Path(tempfile.mkdtemp())
    idx = _idx([("https://iis.example:443", "Microsoft-IIS/10.0 ASP.NET")])
    f = ext_select.highvalue_file("https://iis.example", idx, d)
    assert f, "IIS host should get a high-value bundle"
    body = Path(f).read_text()
    assert "web.config" in body and "trace.axd" in body
    assert ext_select.highvalue_file("http://none.example", {}, d) == ""
    name, paths = ext_select.highvalue_paths(
        "https://s.example", _idx([("https://s.example:443", "Spring")]))
    assert name == "spring" and "actuator/env" in paths

def test_targeting_log_records_plan_and_outcome():
    import tempfile
    from pathlib import Path
    from prima_materia import scribe as audit
    d = Path(tempfile.mkdtemp())
    audit.record_targeting(d, "ffuf", "https://app.example:443",
                           ["/x/Web-Servers/IIS.txt"],
                           extensions="aspx,asmx,ashx", highvalue=True)
    audit.record_outcome(d, "ffuf", "https://app.example:443", "7 hit(s) in 2m")
    log = (d / "targeting.log").read_text()
    assert "PLAN" in log and "DONE" in log
    assert "wl=IIS.txt" in log
    assert "ext=aspx,asmx,ashx" in log and "highvalue=yes" in log
    assert "7 hit(s)" in log

if __name__ == "__main__":
    for _n in list(globals()):
        if _n.startswith("test_"):
            globals()[_n]()
    print("test_ext_select: all passed")
