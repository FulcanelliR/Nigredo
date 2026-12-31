"""End-to-end report-build integration (owed box item): drive the FULL
report build over a fixture outdir and assert the security/integrity behaviors
together in the actual xlsx:
  #28 (reversed by design, operator-only workbook): the raw trufflehog secret IS shown
      in the workbook; the github_secrets_<org>.txt sidecar still holds a 0600 copy.
  #20 subdomain-takeover labeled "lead (verify manually)" for info severity,
      "confirmed" only for high/critical.
  #21 a leftover final_report.partial.xlsx is NOT re-merged (no sheet doubling).
Needs openpyxl (present on the box; Windows can't run this).
"""
import json
import tempfile
import pathlib

import openpyxl
import prima_materia.rubedo as report

SECRET = "AKIAIOSFODNN7EXAMPLE_SECRET"
MARKER = "PARTIAL_MARKER_SHEET"


def _seed(d: pathlib.Path):
    (d / "trufflehog_acme.jsonl").write_text(
        json.dumps({"DetectorName": "AWS", "Verified": True, "Raw": SECRET,
                    "SourceMetadata": {"Data": {"Git": {"repository": "github.com/acme/x"}}}}) + "\n",
        encoding="utf-8")
    (d / "takeover_x.jsonl").write_text(
        json.dumps({"host": "dangling.acme.com", "template-id": "detect-dangling-cname",
                    "info": {"name": "Dangling CNAME", "severity": "info"},
                    "matched-at": "dangling.acme.com"}) + "\n"
        + json.dumps({"host": "gone.acme.com", "template-id": "aws-bucket-takeover",
                      "info": {"name": "S3 Takeover", "severity": "high"},
                      "matched-at": "gone.acme.com"}) + "\n", encoding="utf-8")
    (d / "nuclei_acme.jsonl").write_text(
        json.dumps({"template-id": "x", "host": "h", "info": {"severity": "info"}}) + "\n",
        encoding="utf-8")
    # leftover partial with a unique marker sheet -> must NOT be merged back in
    pw = openpyxl.Workbook(); pw.active.title = MARKER; pw.active["A1"] = "should not reappear"
    pw.save(d / "final_report.partial.xlsx")


def _all_text(wb) -> str:
    out = []
    for ws in wb.worksheets:
        for row in ws.iter_rows(values_only=True):
            out.append(" ".join(str(c) for c in row if c is not None))
    return "\n".join(out)


def test_build_report_e2e():
    with tempfile.TemporaryDirectory() as _d:
        d = pathlib.Path(_d); _seed(d)
        rp = d / "final_report.xlsx"
        report.coagula_report(d, report_path=rp)
        assert rp.exists(), "report was not built"
        wb = openpyxl.load_workbook(rp)
        blob = _all_text(wb)
        # #28 reversed: operator-only workbook shows the raw secret
        assert SECRET in blob, "operator workbook should show the raw trufflehog secret"
        sc = d / "github_secrets_acme.txt"
        assert sc.exists() and SECRET in sc.read_text(encoding="utf-8"), \
            "cleartext sidecar missing or does not hold the secret"
        # #20 takeover labels
        assert "verify manually" in blob, "info takeover not labeled as a lead"
        assert "confirmed" in blob.lower(), "high takeover not labeled confirmed"
        # #21 no partial doubling
        assert MARKER not in wb.sheetnames, "partial report was re-merged (sheet doubling)"


if __name__ == "__main__":
    test_build_report_e2e()
    print("test_report_build_integration: passed")
