"""Central worksheet styling — one look, applied everywhere.

Every sheet-builder used to repeat its own header/fill/width block, so the
workbook drifted into 24 slightly-different styles. This module is the single
source of truth: call style_sheet() after writing rows and every tab comes out
looking like it's from the same paid product.

Design tokens live here (dark slate header, white bold text, banded rows) so a
future restyle is one edit, not 40.
"""
from __future__ import annotations

from openpyxl.styles import Alignment, Font, PatternFill, Border, Side
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.worksheet import Worksheet

# --- design tokens -----------------------------------------------------------
FONT = "Roboto"
FONT_SIZE = 11

HEADER_FILL = PatternFill("solid", fgColor="1F2937")     # dark slate
HEADER_FONT = Font(name=FONT, size=FONT_SIZE, bold=True, color="FFFFFF")
BODY_FONT = Font(name=FONT, size=FONT_SIZE)
BAND_FILL = PatternFill("solid", fgColor="F3F4F6")       # subtle zebra row
_THIN = Side(style="thin", color="E5E7EB")
CELL_BORDER = Border(left=_THIN, right=_THIN, top=_THIN, bottom=_THIN)

# sensible width bounds for auto-fit
_MIN_W, _MAX_W = 10, 70


def style_header(ws: Worksheet, ncols: int, row: int = 1) -> None:
    """Bold dark header row, left-aligned, frozen."""
    for c in range(1, ncols + 1):
        cell = ws.cell(row=row, column=c)
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL
        cell.alignment = Alignment(horizontal="left", vertical="center")
    ws.freeze_panes = ws.cell(row=row + 1, column=1).coordinate


def autofit(ws: Worksheet, ncols: int | None = None, sample_rows: int = 200) -> None:
    """Size each column to its widest cell, clamped to [_MIN_W, _MAX_W].
    Samples the first `sample_rows` so huge sheets stay fast."""
    ncols = ncols or ws.max_column
    for c in range(1, ncols + 1):
        width = _MIN_W
        for r, row in enumerate(ws.iter_rows(min_col=c, max_col=c, max_row=sample_rows)):
            val = row[0].value
            if val is not None:
                width = max(width, min(len(str(val)) + 2, _MAX_W))
        ws.column_dimensions[get_column_letter(c)].width = width


# Above this many body rows, the per-cell banding loop (rows*cols style writes)
# is too slow and bloats the file; switch to one conditional-formatting zebra rule
# plus a column-level body font (cost independent of row count). Smaller sheets
# keep the exact per-cell styling so their appearance is unchanged.
_BAND_PERCELL_MAX_ROWS = 2000


def band_rows(ws: Worksheet, ncols: int, start: int = 2) -> None:
    """Zebra-stripe body rows for readability. Body font applied here too.

    For large sheets this uses a single conditional-formatting rule instead of
    touching every cell — same zebra look, but O(1) in the number of rows."""
    last_row = ws.max_row
    nrows = last_row - start + 1
    if nrows <= 0:
        return
    if nrows <= _BAND_PERCELL_MAX_ROWS:
        for i, row in enumerate(ws.iter_rows(min_row=start, max_col=ncols)):
            fill = BAND_FILL if i % 2 else None
            for cell in row:
                cell.font = BODY_FONT
                if fill:
                    cell.fill = fill
        return
    # Large sheet: one zebra rule over the body range + column-level body font,
    # instead of ~nrows*ncols per-cell writes. ISODD(ROW()) shades rows 3,5,7…
    # (header row 1 is excluded by starting at `start`), matching the per-cell
    # parity above. Header cells keep their explicit style (set earlier), so the
    # column font does not override them.
    from openpyxl.formatting.rule import FormulaRule
    rng = (f"{get_column_letter(1)}{start}:"
           f"{get_column_letter(ncols)}{last_row}")
    ws.conditional_formatting.add(
        rng, FormulaRule(formula=["ISODD(ROW())"], fill=BAND_FILL))
    for c in range(1, ncols + 1):
        ws.column_dimensions[get_column_letter(c)].font = BODY_FONT


def style_sheet(ws: Worksheet, ncols: int | None = None, *,
                widths: dict[int, int] | None = None,
                band: bool = True, tab_color: str | None = None) -> Worksheet:
    """One call to make a finished sheet look professional.

    ws       : the worksheet, already populated with a header row + data.
    ncols    : number of columns (defaults to ws.max_column).
    widths   : optional {col_index: width} to override auto-fit for specific cols.
    band     : zebra-stripe body rows.
    tab_color: optional hex for the sheet tab (e.g. 'B91C1C' for high-value).
    """
    ncols = ncols or ws.max_column
    style_header(ws, ncols)
    if band:
        band_rows(ws, ncols)
    autofit(ws, ncols)
    if widths:                       # explicit overrides win over auto-fit
        for col, w in widths.items():
            ws.column_dimensions[get_column_letter(col)].width = w
    if tab_color:
        ws.sheet_properties.tabColor = tab_color
    return ws


def empty_notice(ws: Worksheet, message: str = "No findings for this target.") -> None:
    """Make a data-less sheet read as intentional, not broken."""
    ws.cell(row=2, column=1, value=message).font = Font(
        name=FONT, size=FONT_SIZE, italic=True, color="6B7280")


# --- tab categorisation + cover page (shared by every workbook builder) -------
# Colour each sheet's tab by its role so a book reads at a glance. First keyword
# match wins; (keywords, label, hex tab colour).
COVER_NAME = "Contents"
_TAB_CATEGORIES = [
    (("at a glance", "findings", "severity", "testssl", "nuclei", "takeover",
      "nomore403", "ffuf", "feroxbuster", "cve", "scan summary", "quickwin"),
     "Findings", "B91C1C"),
    (("email", "spray", "partyon", "dehashed", "snov", "linkedin", "buckets",
      "cloud", "trufflehog", "gitleaks", "files", "secret"),
     "Exposure / credentials", "D97706"),
    (("httpx", "katana", "gau", "web", "burp", "live url", "iis", "sns"),
     "Web surface", "0D9488"),
    (("target", "hosts by port", "shodan", "nessus", "ssh", "dns",
      "subdomain", "dnstwist", "lookalike", "dkim", "fqdn"),
     "Recon / discovery", "2563EB"),
    (("run data", "raw", "metrics", "analytics", "api credit", "error",
      "run notes", "verdict", "orphan"), "Raw / audit", "6B7280"),
]


def tab_category(title: str) -> tuple[str, str]:
    """(label, hex colour) for a sheet title. The cover + the front summary pages
    are emerald; anything unmatched falls to recon-blue."""
    tl = (title or "").lower()
    if tl in (COVER_NAME.lower(), "at a glance", "at a glance summary"):
        return ("Summary", "059669")
    for keys, label, color in _TAB_CATEGORIES:
        if any(k in tl for k in keys):
            return (label, color)
    return ("Recon / discovery", "2563EB")


def apply_tab_colors(wb) -> None:
    """Colour every sheet tab by its category. Never fatal."""
    for ws in wb.worksheets:
        try:
            ws.sheet_properties.tabColor = tab_category(ws.title)[1]
        except Exception:  # noqa: BLE001
            pass


def cover_hyperlink(title: str) -> str:
    """An internal HYPERLINK formula to a sheet's A1 (a clickable TOC entry)."""
    safe = str(title).replace('"', "").replace("'", "")
    return f"=HYPERLINK(\"#'{safe}'!A1\",\"{safe}\")"


def build_cover_sheet(wb, *, client: str, ran_at: str,
                      title_line: str = "NIGREDO  ·  ENGAGEMENT REPORT",
                      subtitle: str = "prima_materia recon/scan orchestrator",
                      headline=None, header_rows: int = 2) -> None:
    """Add a polished front page (title banner, optional headline metrics, a
    severity legend, and a clickable Contents index of every tab) and pin it to
    the front as the active sheet. Shared by the final report, the scan-summary
    book, and the adjudicator rebuild so all three match.

    headline     : optional list of (label, [candidate sheet titles]); the first
                   candidate that exists contributes its content-row count. None
                   => a generic 'Tabs' count only.
    header_rows  : leading non-data rows per sheet (final report = 2 banner+header;
                   the other books = 1 header), so row counts read right.
    """
    ws = wb.create_sheet(COVER_NAME)
    left = Alignment(horizontal="left", vertical="center")

    def _set(r, c, val, font=None, fill=None):
        cell = ws.cell(row=r, column=c, value=val)
        if font:
            cell.font = font
        if fill:
            cell.fill = fill
        cell.alignment = left
        return cell

    dark = PatternFill("solid", fgColor="1F2937")
    title_font = Font(name=FONT, size=20, bold=True, color="FFFFFF")
    sub_font = Font(name=FONT, size=11, color="FFFFFF")
    h_font = Font(name=FONT, size=13, bold=True, color="111827")
    lbl_font = Font(name=FONT, size=11, bold=True)
    val_font = Font(name=FONT, size=11)

    ws.merge_cells("A1:D1"); ws.merge_cells("A2:D2"); ws.merge_cells("A3:D3")
    for r in (1, 2, 3):
        for c in range(1, 5):
            ws.cell(row=r, column=c).fill = dark
    _set(1, 1, title_line, title_font)
    _set(2, 1, f"Client: {client}", sub_font)
    _set(3, 1, f"Generated: {ran_at}   ·   {subtitle}", sub_font)
    ws.row_dimensions[1].height = 30

    r = 5

    def _rows_of(cands):
        for t in cands:
            if t in wb.sheetnames:
                return max(0, wb[t].max_row - header_rows)
        return None

    if headline:
        _set(r, 1, "At a glance", h_font); r += 1
        for label, cands in headline:
            n = _rows_of(cands if isinstance(cands, (list, tuple)) else [cands])
            if n is None:
                continue
            _set(r, 1, label, lbl_font)
            _set(r, 2, n, val_font)
            r += 1
        r += 1

    _set(r, 1, "Severity legend", h_font); r += 1
    for name, bg in [("Critical", "7F1D1D"), ("High", "B91C1C"),
                     ("Medium", "D97706"), ("Low", "CA8A04"), ("Info", "6B7280")]:
        _set(r, 1, name, Font(name=FONT, size=11, bold=True, color="FFFFFF"),
             PatternFill("solid", fgColor=bg))
        r += 1
    r += 1

    _set(r, 1, "Contents", h_font); r += 1
    _set(r, 1, "Tab", HEADER_FONT, HEADER_FILL)
    _set(r, 2, "Rows", HEADER_FONT, HEADER_FILL)
    _set(r, 3, "Section", HEADER_FONT, HEADER_FILL)
    r += 1
    for name in wb.sheetnames:
        if name == COVER_NAME:
            continue
        label, color = tab_category(name)
        link = ws.cell(row=r, column=1, value=cover_hyperlink(name))
        link.font = Font(name=FONT, size=11, color="2563EB", underline="single")
        link.alignment = left
        _set(r, 2, max(0, wb[name].max_row - header_rows), val_font)
        _set(r, 3, label, Font(name=FONT, size=11, color="FFFFFF"),
             PatternFill("solid", fgColor=color))
        r += 1

    ws.column_dimensions["A"].width = 42
    ws.column_dimensions["B"].width = 10
    ws.column_dimensions["C"].width = 24
    ws.column_dimensions["D"].width = 12
    ws.sheet_properties.tabColor = "059669"
    ws.sheet_view.showGridLines = False
    try:
        wb._sheets.remove(ws)
        wb._sheets.insert(0, ws)
        wb.active = 0
    except Exception:  # noqa: BLE001
        pass
