"""Regression: real pentest output carries control bytes (ANSI color, raw HTTP
bodies) and section headers like '=== host ==='. Before the fix those made
openpyxl raise at save time and, under the single guaranteed-save wrapper, drop
every later tab. These pin the cell scrubber so the workbook always saves.

Run directly (`python tests/test_report_save.py`) or via run_all.py.
"""
import tempfile
from pathlib import Path

from openpyxl import Workbook, load_workbook

from prima_materia import report


def test_scrub_strips_control_and_neutralizes_formula():
    assert "\x1b" not in report._scrub("nuclei\x1b[0mout")     # control byte gone
    assert report._scrub("=== hdr ===").startswith("'")        # formula neutralized
    assert report._scrub("-5") == "-5"                         # negative number kept
    assert report._scrub(7) == 7                               # non-strings untouched


def test_table_sheet_saves_with_control_and_formula_cells():
    wb = Workbook()
    rows = [["a\x1bb", "=== header ==="], ["ok", "plain"]]
    report._add_table_sheet(wb, "T", ["c1", "c2"], rows)
    out = Path(tempfile.mkdtemp()) / "t.xlsx"
    wb.save(out)                                 # must NOT raise IllegalCharacterError
    wb2 = load_workbook(out)
    assert "T" in wb2.sheetnames


if __name__ == "__main__":
    test_scrub_strips_control_and_neutralizes_formula()
    test_table_sheet_saves_with_control_and_formula_cells()
    print("test_report_save: all passed")
