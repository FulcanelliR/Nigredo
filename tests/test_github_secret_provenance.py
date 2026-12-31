"""Tests for GitHub secret provenance and the org gate."""
import fnmatch
import json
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


# org gate
def test_get_org_never_guesses_from_domain():
    from prima_materia.circulation import ReconOrchestrator
    from prima_materia import aspect as runmode
    runmode.set_manual(False)
    runmode._ANSWERS.clear()

    def _fake(cfg_org=""):
        return types.SimpleNamespace(_org_prompted=None, dry_run=False,
                                     cfg=types.SimpleNamespace(github_org=cfg_org))

    assert ReconOrchestrator._get_org(_fake(), "acme.com") == ""
    runmode.stash("github_org", "acme-inc")
    assert ReconOrchestrator._get_org(_fake(), "acme.com") == "acme-inc"
    runmode._ANSWERS.clear()
    assert ReconOrchestrator._get_org(_fake("acmecorp"), "acme.com") == "acmecorp"
    runmode._ANSWERS.clear()


# verification off by default
def test_trufflehog_no_verification_by_default():
    from prima_materia import github_enum as G
    d = Path(tempfile.mkdtemp())
    clog = d / "commands.log"
    clog.write_text("")
    G.run_trufflehog("acme-inc", d, clog, verify=False, dry_run=True)
    assert "--no-verification" in clog.read_text()
    assert "unverified" in clog.read_text()
    clog.write_text("")
    G.run_trufflehog("acme-inc", d, clog, verify=True, dry_run=True)
    assert "--no-verification" not in clog.read_text()


# local restricted sidecar
def test_secrets_sidecar_has_cleartext_and_verify_and_is_not_embeddable():
    from prima_materia import distillation as ss
    d = Path(tempfile.mkdtemp())
    (d / "trufflehog_acme-inc.jsonl").write_text(json.dumps({
        "DetectorName": "AWS", "Verified": False,
        "Raw": "AKIAIOSFODNN7EXAMPLEKEY",
        "SourceMetadata": {"Data": {"Github": {
            "repository": "https://github.com/acme-inc/app", "file": "cfg.py",
            "line": 4, "link": "https://github.com/acme-inc/app/blob/x/cfg.py#L4"}}}})
        + "\n", encoding="utf-8")
    p = ss.fix_secrets_sidecar(d)
    assert p is not None and p.name == "github_secrets_acme-inc.txt"
    body = p.read_text()
    assert "AKIAIOSFODNN7EXAMPLEKEY" in body
    assert "aws sts get-caller-identity" in body
    assert "DO NOT SHARE" in body
    assert "github.com/acme-inc/app" in body
    for g in ("commands.log", "resource_log.txt", "*.log",
              "*_targets.txt", "*_errors.txt"):
        assert not fnmatch.fnmatch(p.name, g), g


if __name__ == "__main__":
    mod = sys.modules[__name__]
    fns = [getattr(mod, n) for n in dir(mod) if n.startswith("test_")]
    for fn in fns:
        fn()
        print(f"ok  {fn.__name__}")
    print(f"all {len(fns)} passed")
