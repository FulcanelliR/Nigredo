"""Tests for the adjudicator verdict and orphan/scrub handling."""
import sys
import tempfile
import types
from pathlib import Path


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
from prima_materia import adjudicator as adj   # noqa: E402


def _folder(with_report: bool):
    d = Path(tempfile.mkdtemp())
    (d / "recon_state.json").write_text('{"completed": true, "done": {}}')
    # a tool output
    (d / "nuclei.jsonl").write_text('{"host":"x","info":{"severity":"info"}}\n')
    # config file and dot-file
    (d / "recon_config.json").write_text('{"dehashed_api_key": "SECRET123"}')
    (d / ".api_credits.json").write_text('{"serpapi": 5}')
    if with_report:
        (d / "final_report.xlsx").write_text("x")
    return d


def test_completed_but_no_report_is_not_clean():
    v = adj.audit_folder(_folder(with_report=False))
    assert v["clean_finish"] is False, v
    assert any("NO final_report" in n for n in v["notes"]), v["notes"]


def test_completed_with_report_is_clean():
    v = adj.audit_folder(_folder(with_report=True))
    assert v["clean_finish"] is True, v


def test_config_and_dotfiles_never_orphaned():
    v = adj.audit_folder(_folder(with_report=True))
    orphan_names = {Path(p).name for p in v["orphans"]}
    assert "recon_config.json" not in orphan_names, orphan_names
    assert ".api_credits.json" not in orphan_names, orphan_names


def test_scrub():
    assert adj._scrub("clean") == "clean"
    assert adj._scrub("a\x01b") == "ab"
    assert adj._scrub("=== Verdict ===") == "'=== Verdict ==="
    assert adj._scrub("=cmd()") == "'=cmd()"
    assert adj._scrub(5) == 5


if __name__ == "__main__":
    mod = sys.modules[__name__]
    fns = [getattr(mod, n) for n in dir(mod) if n.startswith("test_")]
    for fn in fns:
        fn()
        print(f"ok  {fn.__name__}")
    print(f"all {len(fns)} passed")
