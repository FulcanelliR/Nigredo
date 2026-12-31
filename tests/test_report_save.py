"""Tests the report cell scrubber and table-sheet save."""
import tempfile
from pathlib import Path

from openpyxl import Workbook, load_workbook

from prima_materia import rubedo as report

def test_scrub_strips_control_and_neutralizes_formula():
    assert "\x1b" not in report._scrub("nuclei\x1b[0mout")
    assert report._scrub("=== hdr ===").startswith("'")
    assert report._scrub("-5") == "-5"
    assert report._scrub(7) == 7

def test_table_sheet_saves_with_control_and_formula_cells():
    wb = Workbook()
    rows = [["a\x1bb", "=== header ==="], ["ok", "plain"]]
    report._add_table_sheet(wb, "T", ["c1", "c2"], rows)
    out = Path(tempfile.mkdtemp()) / "t.xlsx"
    wb.save(out)
    wb2 = load_workbook(out)
    assert "T" in wb2.sheetnames

if __name__ == "__main__":
    test_scrub_strips_control_and_neutralizes_formula()
    test_table_sheet_saves_with_control_and_formula_cells()
    print("test_report_save: all passed")
