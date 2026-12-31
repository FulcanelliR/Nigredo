"""Tests for the BigQuery surgical layer cores and the ext_select consumer."""
import tempfile
from pathlib import Path

import prima_materia.bigquery_wordlist as bq
from prima_materia.bigquery_wordlist import (
    coagula_httparchive_query, within_cap, billed_cap, check_access,
    paths_from_rows, bq_paths_filename, GiB, TiB,
)
from prima_materia import ext_select


def test_build_query_is_date_partitioned_and_host_filtered():
    q = coagula_httparchive_query("full-lab.com", "2024-06-01", limit=5000)
    assert "full-lab.com" in q
    assert "date = '2024-06-01'" in q          # single-partition prune = bounded scan
    assert "SELECT DISTINCT url" in q           # only the url column is scanned
    assert "LIMIT 5000" in q
    # quotes are stripped from inputs
    assert coagula_httparchive_query("a'b", "d", limit=1).count("'") % 2 == 0


def test_within_cap_boundary():
    assert within_cap(5 * GiB, 5 * GiB) is True       # at cap is allowed
    assert within_cap(5 * GiB + 1, 5 * GiB) is False  # over cap refused
    assert within_cap(1 * TiB, 5 * GiB) is False       # a full-TiB scan is refused
    assert within_cap("bad", 5 * GiB) is False


def test_paths_from_rows():
    rows = [
        "https://full-lab.com/wp-login.php?x=1",
        "https://full-lab.com/wp-login.php#frag",   # dedupes with the above
        "https://full-lab.com/",                      # bare root dropped
        "https://full-lab.com/api/v1/users",
        "not a url",
    ]
    paths = paths_from_rows(rows)
    assert paths == ["api/v1/users", "wp-login.php"]   # sorted, deduped, no bare /


def test_bq_paths_filename_sanitized():
    assert bq_paths_filename("Full-Lab.com") == "bq_paths_full-lab.com.txt"
    assert "/" not in bq_paths_filename("a/b:c")


def test_billed_cap_is_greater_of_cap_and_estimate():
    assert billed_cap(5 * GiB, 2 * GiB) == 5 * GiB     # within cap -> cap is the ceiling
    assert billed_cap(1 * GiB, 3 * GiB) == 3 * GiB     # approved over-cap -> the estimate
    assert billed_cap(5 * GiB, "bad") == 5 * GiB        # bad estimate -> fall back to cap


def test_check_access_false_without_client():
    orig = bq._client
    bq._client = lambda project="": None               # no google-cloud-bigquery / creds
    try:
        assert bq.check_access("any-project") is False
    finally:
        bq._client = orig


def test_ext_select_consumes_bq_paths():
    with tempfile.TemporaryDirectory() as d:
        Path(d, bq_paths_filename("full-lab.com")).write_text("admin\napi/\n", encoding="utf-8")
        got = ext_select.bq_paths_file("https://full-lab.com/", d)
        assert got.endswith(bq_paths_filename("full-lab.com"))
        # a host with no file returns empty
        assert ext_select.bq_paths_file("https://other.example/", d) == ""
