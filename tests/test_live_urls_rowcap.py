"""Tests that a large source sheet is row-capped with a truncation marker."""
import sys
import types


def _stub_openpyxl():
    class Any:
        def __init__(self, *a, **k): pass
        def __call__(self, *a, **k): return self
        def __getattr__(self, n): return Any()
    for mod in ("openpyxl", "openpyxl.styles", "openpyxl.utils",
                "openpyxl.worksheet", "openpyxl.worksheet.table",
                "openpyxl.worksheet.datavalidation", "openpyxl.chart",
                "openpyxl.drawing", "openpyxl.drawing.image"):
        m = types.ModuleType(mod)
        m.__getattr__ = lambda n: Any
        sys.modules.setdefault(mod, m)


_stub_openpyxl()
from prima_materia import distillation as ss   # noqa: E402


class _Cell:
    def __init__(self, value=None):
        self.value = value
        self.font = self.fill = self.alignment = None


class _Dim:
    width = 0


class _WS:
    def __init__(self):
        self.cells = {}
        self.freeze_panes = None
        self._dims = {}

    def cell(self, row, column, value=None):
        c = _Cell(value)
        self.cells[(row, column)] = c
        return c

    @property
    def column_dimensions(self):
        return _DimDict(self._dims)


class _DimDict(dict):
    def __getitem__(self, k):
        return self.setdefault(k, _Dim())


class _WB:
    def __init__(self):
        self.sheets = []

    def create_sheet(self, title):
        ws = _WS()
        ws.title = title
        self.sheets.append(ws)
        return ws


def test_live_urls_capped_with_marker():
    orig = ss._SHEET_ROW_CAP
    ss._SHEET_ROW_CAP = 3
    try:
        wb = _WB()
        urls = [f"https://h{i}.example.com/" for i in range(5)]
        ss.add_live_urls_sheet(wb, urls)
        ws = wb.sheets[0]
        values = [c.value for (_r, _c), c in sorted(ws.cells.items())]
        assert sum(1 for v in values if v and v.startswith("https://")) == 3
        assert any("truncated" in str(v) for v in values), values
        assert any("2 more" in str(v) for v in values), values
    finally:
        ss._SHEET_ROW_CAP = orig


def test_live_urls_under_cap_all_written():
    wb = _WB()
    urls = [f"https://h{i}.example.com/" for i in range(4)]
    ss.add_live_urls_sheet(wb, urls)
    ws = wb.sheets[0]
    values = [c.value for (_r, _c), c in ws.cells.items()]
    assert sum(1 for v in values if v and v.startswith("https://")) == 4
    assert not any("truncated" in str(v) for v in values)


if __name__ == "__main__":
    mod = sys.modules[__name__]
    fns = [getattr(mod, n) for n in dir(mod) if n.startswith("test_")]
    for fn in fns:
        fn()
        print(f"ok  {fn.__name__}")
    print(f"all {len(fns)} passed")
