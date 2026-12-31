"""Tests the Salt file-enum and document discovery section."""
import tempfile

from prima_materia import salt as fe


def test_summarize_counts_all_unique_then_slices():
    count, samples = fe.reduce(["a", "b", "c", "d", "e", "f", "a"], 5)
    assert count == 6
    assert samples == ["a", "b", "c", "d", "e"]


def test_platform_classifier_is_data_driven():
    assert fe.augur_platform("https://acme.s3.amazonaws.com/x.pdf") == "AWS S3"
    assert fe.augur_platform("https://d1.cloudfront.net/x.pdf") == "AWS CloudFront"
    assert fe.augur_platform("https://example.com/x.pdf") == ""


def test_catalogs_load_from_package():
    assert len(fe.imbibe_platforms()) > 10
    assert len(fe.imbibe_catalog()["categories"]) > 5


def test_scan_shows_osint_findings_verbatim():
    txt = ("email a.b@corp.example.com ip 10.0.0.5 user CORP\\jdoe "
           "key AKIAIOSFODNN7EXAMPLE password x unc \\\\srv\\share\\q.docx")
    r = fe.sift_text(txt)
    assert "a.b@corp.example.com" in r["TextFindings"]
    assert r["email"]["count"] == 1
    assert r["private_ipv4"]["count"] == 1
    assert r["ad_user"]["count"] == 1
    assert r["aws_access_key"]["count"] == 1
    assert "AKIAIOSFODNN7EXAMPLE" in r["TextFindings"]
    assert "password" in r["keywords"]


def test_scan_accepts_bytes_too():
    assert "@" in fe.sift_text(b"reach me at x@y.com").get("TextFindings", "")


def test_extract_text_plaintext():
    assert "hello" in fe.distill_text(b"hello world", "txt")


def test_funnelweb_discovery_is_noop_without_output():
    with tempfile.TemporaryDirectory() as d:
        assert fe._funnelweb_file_urls(d, set(), set()) == set()


def test_contract_preserved():
    assert "pdf" in fe.BASIC_FILE_TYPES
    assert fe.CLEANED_COLUMNS[:4] == ["URL", "FileName", "FileType", "Platform"]
    assert "SHA256" in fe.RAW_COLUMNS and "TextFindings" in fe.RAW_COLUMNS


def test_scope_stays_on_target_domain():
    serp = [
        "https://example.com/a.pdf",
        "https://files.example.com/b.pdf",
        "https://evil.com/c.pdf",
        "https://acme.sharepoint.com/d.docx",
    ]
    allow = fe.distill_allowlist(serp, ["example.com"])
    assert allow == {"example.com"}
    assert "evil.com" not in allow
    assert "acme.sharepoint.com" not in allow
    assert fe.within_allowlist("https://example.com/a.pdf", allow)
    assert fe.within_allowlist("https://files.example.com/b.pdf", allow)
    assert not fe.within_allowlist("https://evil.com/c.pdf", allow)
    assert not fe.within_allowlist("https://acme.sharepoint.com/d.docx", allow)
    assert not fe.within_allowlist("https://notexample.com/e.pdf", allow)


def test_offdomain_redirect_is_quarantined_and_logged():
    import os
    from pathlib import Path
    orig_seam = fe._seam_search_urls
    orig_fetch = fe.glean_fetch
    try:
        fe._seam_search_urls = (
            lambda q, cfg, ledger=None:
            ["https://example.com/a.pdf"] if "filetype:pdf" in q else [])
        fe.glean_fetch = (
            lambda url, timeout, max_bytes, ua, proxies=None:
            (b"%PDF-1.4 fake", "application/pdf", "https://cdn.other-host.net/a.pdf"))
        with tempfile.TemporaryDirectory() as d:
            fe.transmute_files("example.com", d, api_key="", types=["pdf"],
                             apex_domains=["example.com"], sensitive_dorks=False,
                             use_crawler=False)
            review = Path(d) / "salt_example.com_review"
            files = Path(d) / "salt_example.com_files"
            rv = Path(d) / "salt_example.com.redirect_review.txt"
            assert review.is_dir() and any(review.iterdir())
            assert rv.is_file()
            txt = rv.read_text()
            assert "cdn.other-host.net" in txt
            assert "https://example.com/a.pdf" in txt
            assert not files.exists() or not any(files.rglob("*.pdf"))
    finally:
        fe._seam_search_urls = orig_seam
        fe.glean_fetch = orig_fetch


def test_http_fetch_accepts_proxy_arg():
    import inspect
    assert "proxies" in inspect.signature(fe.glean_fetch).parameters
    assert "proxy" in inspect.signature(fe.transmute_files).parameters


def test_xlsx_content_is_scanned():
    if fe.openpyxl is None:
        return
    import io
    try:
        wb = fe.openpyxl.Workbook()
        ws = wb.active
        ws["A1"] = "aws key"
        ws["B1"] = "AKIAIOSFODNN7EXAMPLE"
        buf = io.BytesIO()
        wb.save(buf)
    except Exception:
        return
    content = buf.getvalue()
    if content[:2] != b"PK":
        return
    text = fe.distill_text(content, "xlsx")
    assert "AKIAIOSFODNN7EXAMPLE" in text
    assert fe.sift_text(text).get("aws_access_key", {}).get("count", 0) == 1


def test_pptx_zip_fallback_reads_slide_xml():
    import io
    import zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("ppt/slides/slide1.xml",
                   "<p:sld><a:t>contact admin@corp.example.com</a:t>"
                   "<a:t>AKIAIOSFODNN7EXAMPLE</a:t></p:sld>")
    content = buf.getvalue()
    assert "admin@corp.example.com" in fe._pptx_text_from_zip(content)
    assert "AKIAIOSFODNN7EXAMPLE" in fe.distill_text(content, "pptx")


def test_unc_deescape_vs_ad_user():
    unc = "\\" * 4 + "server" + "\\" * 2 + "share.docx"
    r = fe.sift_text("backup at " + unc)
    assert "unc_path" in r
    assert "ad_user" not in r
    r2 = fe.sift_text("login CORP" + "\\" + "jdoe today")
    assert "ad_user" in r2
    assert "unc_path" not in r2
    pdf_unc = "\\corp-fileserver\\finance\\q4"
    r3 = fe.sift_text("see " + pdf_unc + " for the file")
    assert "unc_path" in r3
    assert "ad_user" not in r3
    r4 = fe.sift_text("open C:" + "\\" + "Users" + "\\" + "ops report")
    assert "win_path" in r4
    assert "unc_path" not in r4


def test_keyword_word_boundary():
    assert "secret" not in fe.sift_text("x akianotasecretvalue y").get("keywords", [])
    assert "secret" in fe.sift_text("the secret is here").get("keywords", [])
    assert "jdbc:" in fe.sift_text("db jdbc:mysql://h/db").get("keywords", [])


def test_seam_filetype_post_filter():
    from prima_materia import oracle as _orc
    orig = _orc.divine
    _orc.divine = lambda q, cfg, max_results=20, on_call=None: [
        {"link": "https://x.example/a.pdf"},
        {"link": "https://x.example/blog/post"},
        {"link": "https://x.example/b.html"},
    ]
    try:
        urls = fe._seam_search_urls(
            "site:x filetype:pdf",
            _orc.OracleConfig(tavily_key="t", order=("tavily",)))
    finally:
        _orc.divine = orig
    assert urls == ["https://x.example/a.pdf"]


def test_ext_from_query_hints():
    e = fe.augur_ext
    assert e("https://x.example/core/media/media.nl?id=1&c=2&h=ab&_xt=.pdf") == "pdf"
    assert e("https://b.s3.amazonaws.com/k?response-content-type=application%2Fpdf&X-Amz-Signature=a") == "pdf"
    assert e("https://b.s3.amazonaws.com/k?response-content-disposition="
             "attachment%3B%20filename%3D%22Q4%20plan.docx%22") == "docx"
    assert e("https://a.blob.core.windows.net/c/blob?sv=1&rsct=application%2Fmsword&sig=z") == "doc"
    assert e("https://a.blob.core.windows.net/c/blob?rscd=attachment%3B%20filename%3Dr.xlsx") == "xlsx"
    assert e("https://docs.google.com/spreadsheets/d/ID/export?format=xlsx") == "xlsx"
    assert e("https://x.example/sites/s/_layouts/15/download.aspx?SourceUrl=%2Fsites%2Fs%2FDocs%2Fa.pptx") == "pptx"
    assert e("https://x.example/documents/20142/33001/Report.pdf/"
             "0140bccc-9d47-41ea-94a9-ca5d35b2964c") == "pdf"


def test_ext_path_wins_and_old_behavior_kept():
    e = fe.augur_ext
    assert e("https://x.example/a.pdf?response-content-type=text%2Fcsv") == "pdf"
    assert e("https://x.example/b.html") == "html"
    assert e("https://x.example/blog/post") == ""
    assert e("https://x.example/LinkClick.aspx?fileticket=abc") == "aspx"
    assert e("https://x.example/export?format=pdf") == ""


def test_handler_urls_are_candidates():
    for u in (
        "https://x.example/-/media/Files/Annual-Report.ashx",
        "https://x.example/-/media/Files/Annual-Report.ashx?la=en",
        "https://x.example/LinkClick.aspx?fileticket=abc%3d&tabid=40",
        "https://x.example/DocumentCenter/View/37323/VolunteerApplicationPDF",
        "https://x.example/sites/s/_layouts/15/download.aspx?UniqueId=0140bccc",
        "https://x.example/sfc/servlet.shepherd/document/download/069xx",
        "https://x.example/c/document_library/get_file?uuid=u&groupId=1",
        "https://x.example/core/media/media.nl?id=1&c=2&h=ab",
    ):
        assert fe.augur_handler(u), u
        assert fe.is_candidate(u), u
    for u in ("https://x.example/blog/post", "https://x.example/b.html",
              "https://x.example/-/media/logo.png", "https://x.example/page.aspx?id=3"):
        assert not fe.is_candidate(u), u


def test_new_platform_labels():
    p = fe.augur_platform
    assert p("https://x.example/-/media/Files/r.ashx") == "Sitecore"
    assert p("https://x.example/LinkClick.aspx?fileticket=abc") == "DNN"
    assert p("https://x.example/getmedia/0140bccc-9d47-41ea-94a9-ca5d35b2964c/r.pdf") == "Kentico"
    assert p("https://x.example/c/document_library/get_file?uuid=u") == "Liferay"
    assert p("https://x.example/content/dam/site/r.pdf") == "Adobe Experience Manager"
    assert p("https://x.example/sites/default/files/r.pdf") == "Drupal"
    assert p("https://x.example/DocumentCenter/View/37323/App") == "CivicPlus"
    assert p("https://x.example/sfc/servlet.shepherd/document/download/069") == "Salesforce"


def test_seam_filter_keeps_handler_urls():
    from prima_materia import oracle as _orc
    orig = _orc.divine
    _orc.divine = lambda q, cfg, max_results=20, on_call=None: [
        {"link": "https://x.example/a.pdf"},
        {"link": "https://x.example/blog/post"},
        {"link": "https://x.example/c.docx"},
        {"link": "https://x.example/DocumentCenter/View/12/Budget"},
        {"link": "https://x.example/sites/s/_layouts/15/download.aspx?SourceUrl=%2Fd%2Fe.docx"},
    ]
    try:
        urls = fe._seam_search_urls(
            "site:x filetype:pdf",
            _orc.OracleConfig(tavily_key="t", order=("tavily",)))
    finally:
        _orc.divine = orig
    assert urls == ["https://x.example/a.pdf",
                    "https://x.example/DocumentCenter/View/12/Budget"]


def test_funnelweb_harvest_keeps_handler_urls():
    from pathlib import Path
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "funnelweb_urls.txt").write_text(
            "https://example.com/DocumentCenter/View/12/Budget\n"
            "https://example.com/core/media/media.nl?id=1&c=2&h=ab&_xt=.pdf&x=1\n"
            "https://example.com/about\n"
            "https://evil.com/LinkClick.aspx?fileticket=q\n")
        oos: set = set()
        got = fe._funnelweb_file_urls(d, {"example.com"}, oos)
        assert got == {"https://example.com/DocumentCenter/View/12/Budget",
                       "https://example.com/core/media/media.nl?id=1&c=2&h=ab&_xt=.pdf&x=1"}
        assert oos == {"https://evil.com/LinkClick.aspx?fileticket=q"}


def _run_handler_fetch(url, body, ctype):
    from pathlib import Path
    orig_seam, orig_fetch = fe._seam_search_urls, fe.glean_fetch
    try:
        fe._seam_search_urls = lambda q, cfg, ledger=None: [url] if "filetype:pdf" in q else []
        fe.glean_fetch = lambda u, timeout, max_bytes, ua, proxies=None: (body, ctype, u)
        with tempfile.TemporaryDirectory() as d:
            fe.transmute_files("example.com", d, api_key="", types=["pdf"],
                               apex_domains=["example.com"], sensitive_dorks=False,
                               use_crawler=False)
            files = Path(d) / "salt_example.com_files"
            saved = sorted(p.name for p in files.rglob("*") if p.is_file()) if files.exists() else []
            return saved, (Path(d) / "salt_example.com.raw.csv").read_text(encoding="utf-8")
    finally:
        fe._seam_search_urls, fe.glean_fetch = orig_seam, orig_fetch


def test_handler_url_typed_by_content_type_and_named():
    saved, raw = _run_handler_fetch(
        "https://example.com/DocumentCenter/View/12/Budget", b"%PDF-1.4 fake", "application/pdf")
    assert "Budget.pdf" in saved
    assert ",Budget.pdf,pdf,CivicPlus," in raw


def test_handler_url_serving_html_is_not_saved():
    saved, raw = _run_handler_fetch(
        "https://example.com/DocumentCenter/View/12/Budget", b"<html>login</html>", "text/html")
    assert saved == []
    assert "served a web page" in raw


if __name__ == "__main__":
    for _n in list(globals()):
        if _n.startswith("test_"):
            globals()[_n]()
    print("test_salt_rework: all passed")
