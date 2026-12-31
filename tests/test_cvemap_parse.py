"""Tests for vulnx result parsing in cvemap_tool.run_product."""
import sys
import json
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from prima_materia import cvemap_tool as C


class _FakeProc:
    def __init__(self, out):
        self.stdout, self.stderr, self.returncode = out, "", 0


def _patch_vulnx(out):
    orig = C.subprocess.run
    C.subprocess.run = lambda *a, **k: _FakeProc(out)
    return orig


def test_unwraps_vulnx_results_object():
    out = json.dumps({"count": 2, "facets": {}, "total": 2, "results": [
        {"cve_id": "CVE-2020-0001", "cvss_score": 9.8, "severity": "CRITICAL",
         "epss_score": 0.97, "is_kev": True, "is_poc": True, "is_template": False},
        {"cve_id": "CVE-2020-0002", "cvss_score": 5.0, "is_kev": False},
    ]})
    orig = _patch_vulnx(out)
    try:
        hits = C.run_product("apache")
    finally:
        C.subprocess.run = orig
    assert len(hits) == 2, hits
    assert hits[0].cve_id == "CVE-2020-0001" and hits[0].is_kev and hits[0].has_poc
    assert hits[1].cve_id == "CVE-2020-0002" and not hits[1].is_kev


def test_bare_list_still_parses():
    out = json.dumps([{"cve_id": "CVE-2019-1234", "cvss_score": 7.5}])
    orig = _patch_vulnx(out)
    try:
        hits = C.run_product("x")
    finally:
        C.subprocess.run = orig
    assert len(hits) == 1 and hits[0].cve_id == "CVE-2019-1234"


def test_empty_results_list():
    out = json.dumps({"count": 0, "results": [], "total": 0})
    orig = _patch_vulnx(out)
    try:
        hits = C.run_product("nothing")
    finally:
        C.subprocess.run = orig
    assert hits == []


if __name__ == "__main__":
    for _n in [n for n in dir() if n.startswith("test_")]:
        globals()[_n]()
        print("PASS", _n)
    print("ok")
