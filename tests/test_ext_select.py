"""Regression: per-target extension selection. Locks in the two rules that keep
it safe — trim HARD when a stack is positively known, and fall back to the full
configured list whenever we are not sure, so an unfingerprinted or ambiguous host
is never under-covered.

Run directly (`python tests/test_ext_select.py`) or via run_all.py.
"""
from prima_materia import ext_select

FALLBACK = "php,html,txt,asp,aspx,jsp,json"


def _idx(url_blobs):
    """Build an index the way build_index would, but from (url, 'webserver tech')
    pairs so the test doesn't need an httpx file on disk."""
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
    # host not in the index at all -> configured list unchanged
    assert ext_select.select_extensions("http://nope.example", {}, FALLBACK) == FALLBACK


def test_ambiguous_stack_falls_back():
    # a host advertising BOTH php and asp.net is ambiguous -> no trim
    idx = _idx([("https://mix.example:443", "Microsoft-IIS/10.0 ASP.NET PHP")])
    assert ext_select.select_extensions("https://mix.example", idx, FALLBACK) == FALLBACK


def test_javascript_is_not_java():
    # 'JavaScript' must NOT trigger the Java set (substring trap)
    idx = _idx([("http://spa.example:80", "nginx JavaScript")])
    # nginx + JavaScript has no positive language signal -> fall back, not Java
    out = ext_select.select_extensions("http://spa.example", idx, FALLBACK)
    assert out == FALLBACK
    assert "jsp" not in set(out.split(",")) or out == FALLBACK


def test_per_port_separation():
    # IIS on :443, Tomcat on :8080 — each port trimmed to its own stack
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
    # WordPress-on-Apache resolves to wordpress (specific), not apache (server)
    p = _product("http://blog.example", [("http://blog.example:80", "Apache WordPress PHP")])
    assert p and p[0] == "wordpress"
    # plain Tomcat
    p = _product("http://app.example", [("http://app.example:80", "Apache-Coyote/1.1")])
    assert p and p[0] == "tomcat"
    # plain nginx with no app -> nginx (high-value only)
    p = _product("http://edge.example", [("http://edge.example:80", "nginx")])
    assert p and p[0] == "nginx"
    # nothing recognized
    assert _product("http://x.example", [("http://x.example:80", "SomeRandomServer/9")]) is None


def test_select_wordlist_falls_back_without_seclists():
    # On a box without SecLists installed (this one), a dedicated-list stack must
    # fall back to the caller's raft path rather than returning a dead path.
    idx = _idx([("https://iis.example:443", "Microsoft-IIS/10.0 ASP.NET")])
    assert ext_select.select_wordlist("https://iis.example", idx, "RAFT") == "RAFT"
    # a framework with no dedicated list always keeps raft
    idx = _idx([("http://l.example:80", "Laravel PHP")])
    assert ext_select.select_wordlist("http://l.example", idx, "RAFT") == "RAFT"
    # an unknown host keeps raft
    assert ext_select.select_wordlist("http://none.example", {}, "RAFT") == "RAFT"


def test_highvalue_bundle():
    import tempfile
    from pathlib import Path
    d = Path(tempfile.mkdtemp())
    idx = _idx([("https://iis.example:443", "Microsoft-IIS/10.0 ASP.NET")])
    f = ext_select.highvalue_file("https://iis.example", idx, d)
    assert f, "IIS host should get a high-value bundle"
    body = Path(f).read_text()
    assert "web.config" in body and "trace.axd" in body
    # a host with no recognized stack gets no bundle
    assert ext_select.highvalue_file("http://none.example", {}, d) == ""
    # spring actuator paths
    name, paths = ext_select.highvalue_paths(
        "https://s.example", _idx([("https://s.example:443", "Spring")]))
    assert name == "spring" and "actuator/env" in paths


def test_targeting_log_records_plan_and_outcome():
    import tempfile
    from pathlib import Path
    from prima_materia import audit
    d = Path(tempfile.mkdtemp())
    audit.record_targeting(d, "ffuf", "https://app.example:443",
                           ["/x/Web-Servers/IIS.txt"],
                           extensions="aspx,asmx,ashx", highvalue=True)
    audit.record_outcome(d, "ffuf", "https://app.example:443", "7 hit(s) in 2m")
    log = (d / "targeting.log").read_text()
    assert "PLAN" in log and "DONE" in log
    assert "wl=IIS.txt" in log          # basename only, not the full path
    assert "ext=aspx,asmx,ashx" in log and "highvalue=yes" in log
    assert "7 hit(s)" in log


if __name__ == "__main__":
    for _n in list(globals()):
        if _n.startswith("test_"):
            globals()[_n]()
    print("test_ext_select: all passed")
