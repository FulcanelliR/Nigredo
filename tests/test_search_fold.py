"""Tests the shared search-provider seam used by file and email enum."""
from prima_materia import oracle as orc
from prima_materia import salt, mercurius
from prima_materia.recipe import ReconConfig


class _Ledger:
    caps: dict = {}

    def __init__(self):
        self.meters = []

    def gate(self, *_a):
        return True

    def record(self, name, n, **_k):
        self.meters.append((name, n))


def test_provider_config_prefers_chosen():
    cfg = ReconConfig(search_provider="tavily", tavily_key="x")
    pc = cfg.provider_config()
    assert pc.order[0] == "tavily"
    assert orc.active_oracle(pc) == "tavily"


def test_provider_config_auto_by_key():
    cfg = ReconConfig(serpapi_key="k")
    assert orc.active_oracle(cfg.provider_config()) == "serpapi"


def test_salt_seam_urls_filters_and_meters():
    pc = orc.OracleConfig(tavily_key="x", order=("tavily",))
    ledger = _Ledger()
    orig = orc.divine

    def fake(_q, _cfg, max_results=20, provider="", on_call=None):
        if on_call:
            on_call("tavily", 1)
        return [{"link": "https://a.example/x.pdf"}, {"link": ""}]

    orc.divine = fake
    try:
        urls = salt._seam_search_urls("site:x filetype:pdf", pc, ledger=ledger)
    finally:
        orc.divine = orig
    assert urls == ["https://a.example/x.pdf"]
    assert ledger.meters == [("tavily", 1)]


def test_mercurius_hits_via_seam_builds_and_filters():
    pc = orc.OracleConfig(tavily_key="x", order=("tavily",))
    orig = orc.divine

    def fake(_q, _cfg, max_results=20, provider="", on_call=None):
        return [
            {"link": "https://www.linkedin.com/in/jane-smith",
             "title": "Jane Smith | LinkedIn", "snippet": ""},
            {"link": "https://example.com/not-a-profile", "title": "x",
             "snippet": ""},
        ]

    orc.divine = fake
    try:
        hits = mercurius.glean_via_seam("Acme", pc)
    finally:
        orc.divine = orig
    assert len(hits) == 1
    assert "jane-smith" in hits[0].url
    assert hits[0].title == "Jane Smith | LinkedIn"


def test_tavily_bare_site_uses_domain_label():
    q, domains = orc.divine_translate("site:full-lab.com")
    assert domains == ["full-lab.com"]
    assert "site:" not in q
    assert q == "full-lab"


def test_tavily_include_domains_drops_path():
    q, domains = orc.divine_translate('site:linkedin.com/in "Acme"')
    assert domains == ["linkedin.com"]
    assert "Acme" in q
    assert '"' not in q


def test_ensure_query_terms_only_when_bare():
    assert orc._ensure_query_terms("site:acme.com report") == "site:acme.com report"
    assert orc._ensure_query_terms("site:acme.com") == "site:acme.com acme"


def test_ddg_ad_links_detected():
    assert orc._is_ddg_ad("https://duckduckgo.com/y.js?ad_domain=x.com")
    assert orc._is_ddg_ad("https://r.example/?ad_provider=bingv7aa")
    assert not orc._is_ddg_ad("https://full-lab.com/report.pdf")


def test_retry_after_seconds_parse():
    class _R:
        headers = {"Retry-After": "2"}

    class _R2:
        headers = {}
    assert orc._retry_after_seconds(_R()) == 2.0
    assert orc._retry_after_seconds(_R2(), default=1.5) == 1.5


if __name__ == "__main__":
    for _n, _f in sorted(globals().items()):
        if _n.startswith("test_") and callable(_f):
            _f()
            print(f"ok {_n}")
