"""Tests for tech-name cleaning and the FunnelWeb technology collector."""
import tempfile
from pathlib import Path

from prima_materia.cvemap_tool import _clean_products, collect_funnelweb_technologies


def test_multiword_tech_not_collapsed_to_vendor():
    q = _clean_products(["Apache Tomcat:9.0.30", "Apache HTTP Server:2.4.41"])
    assert "apache:tomcat" in q
    assert "apache:http_server" in q
    assert "apache" not in q


def test_iis_alias():
    assert _clean_products(["Microsoft-IIS:10.0"]) == ["microsoft:iis"]


def test_single_word_tech_kept():
    assert _clean_products(["nginx:1.27.0"]) == ["nginx"]


def test_server_header_slash_version_not_mangled():
    assert _clean_products(["nginx/1.18.0"]) == ["nginx"]
    q = _clean_products(["Apache/2.4.41 (Ubuntu)"])
    assert "apache" in q
    assert "ubuntu" not in q
    assert "apache2.4.41" not in q
    assert _clean_products(["Apache Tomcat:9.0.30"]) == ["apache:tomcat"]


def test_multiword_generic_last_word_joined_not_bare_token():
    assert _clean_products(["jQuery UI"]) == ["jquery_ui"]
    assert _clean_products(["Google Tag Manager"]) == ["google_tag_manager"]
    assert _clean_products(["Amazon Web Services"]) == ["amazon_web_services"]
    assert "ui" not in _clean_products(["jQuery UI"])
    assert "services" not in _clean_products(["Amazon Web Services"])
    assert _clean_products(["Oracle WebLogic"]) == ["weblogic"]


def test_funnelweb_reads_raw_csv_and_skips_cdn_document():
    d = Path(tempfile.mkdtemp())
    site = d / "example.com"
    site.mkdir()
    (site / "raw.csv").write_text(
        "Category,Detail,Source URL,Local Path,Notes\n"
        "server,nginx,https://example.com,,\n"
        "CDN Document,brochure.pdf,https://cdn.example.com/brochure.pdf,,\n",
        encoding="utf-8")
    found = collect_funnelweb_technologies(d)
    assert "nginx" in found
    assert "brochure.pdf" not in found


if __name__ == "__main__":
    for _n in list(globals()):
        if _n.startswith("test_"):
            globals()[_n]()
    print("test_cvemap_tech: all passed")
