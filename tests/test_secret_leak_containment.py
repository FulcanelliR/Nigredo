"""Tests that cleartext secrets never reach a client-facing workbook sheet."""
import json
import tempfile
from pathlib import Path

import prima_materia.codex as wbk
import prima_materia.adjudicator as adj


def _seed(d: Path):
    (d / "trufflehog_acme.jsonl").write_text(
        json.dumps({"DetectorName": "AWS", "Verified": True,
                    "Raw": "AKIAIOSFODNN7EXAMPLE_SECRET"}) + "\n", encoding="utf-8")
    (d / "github_secrets_acme.txt").write_text(
        "# LOCAL, RESTRICTED - DO NOT SHARE\nsecret: AKIAIOSFODNN7EXAMPLE_SECRET\n",
        encoding="utf-8")
    (d / "nuclei_acme.jsonl").write_text(
        json.dumps({"template-id": "x", "host": "h"}) + "\n", encoding="utf-8")


def test_trufflehog_has_no_scribe_cluster():
    with tempfile.TemporaryDirectory() as _d:
        d = Path(_d); _seed(d)
        tools = {c["tool"] for c in wbk.per_tool_clusters(d)}
        assert "trufflehog" not in tools, "trufflehog raw must not get a scribe sheet"
        assert "nuclei" in tools, "normal tools must still get a scribe sheet"


def test_sidecar_not_in_orphans_and_trufflehog_claimed():
    with tempfile.TemporaryDirectory() as _d:
        d = Path(_d); _seed(d)
        v = adj.audit_folder(d)
        orphan_names = [Path(f).name for f in v["orphans"]]
        assert not any(n.startswith("github_secrets_") for n in orphan_names), \
            "the cleartext sidecar must not be an orphan (would land in the Orphans sheet)"
        # trufflehog stays claimed by _TOOL_FILE_PATTERNS, so it is not an orphan either
        assert not any(n.startswith("trufflehog_") for n in orphan_names)
        assert "trufflehog" in v["tools_with_output"]


if __name__ == "__main__":
    for _n in list(globals()):
        if _n.startswith("test_"):
            globals()[_n]()
    print("test_secret_leak_containment: all passed")
