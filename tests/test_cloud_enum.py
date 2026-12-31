"""Tests for cloud_enum decision helpers and command building."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from prima_materia import cloud_enum as C


def test_default_depth_is_quick():
    assert C.CLOUD_ENUM_DEPTH_DEFAULT == "quick"
    assert C.purify_depth(None) == "quick"
    assert C.purify_depth("bogus") == "quick"
    assert C.purify_depth("full") == "full"


def test_quick_command_uses_quickscan_no_mutations():
    cmd = C.coagula_command("cloud_enum", ["acme"], Path("x.log"), [], depth="quick")
    assert "-qs" in cmd
    assert "-m" not in cmd and "-b" not in cmd


def test_normal_command_uses_mutations():
    cmd = C.coagula_command("cloud_enum", ["acme"], Path("x.log"), [], depth="normal")
    assert "-m" in cmd and "-b" in cmd


def test_seeds_present_logic():
    assert C._seeds_present(["mybucket"], "") is True       # harvested name
    assert C._seeds_present([], "Acme Corp") is True        # company
    assert C._seeds_present([], "   ") is False             # blank company
    assert C._seeds_present([], "") is False                # nothing -> skip


def test_require_seeds_skips_when_no_seeds():
    import tempfile
    outdir = Path(tempfile.mkdtemp())
    res = C.transmute("example.com", outdir, outdir / "cmd.log",
                    company="", require_seeds=True, dry_run=False)
    assert res is None
    assert list(outdir.glob("cloud_enum_*.log")) == []


if __name__ == "__main__":
    for _n in [n for n in dir() if n.startswith("test_")]:
        globals()[_n]()
        print("PASS", _n)
    print("ok")
