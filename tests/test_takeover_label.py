"""Tests subdomain-takeover severity labeling."""
import json
import tempfile
from pathlib import Path

from prima_materia.takeover import solve_takeover, takeover_label


def test_label_confirmed_only_for_high_critical():
    assert takeover_label("high") == "Subdomain Takeover (confirmed)"
    assert takeover_label("CRITICAL") == "Subdomain Takeover (confirmed)"
    for s in ("info", "low", "medium", "", None, "unknown"):
        assert takeover_label(s) == "Subdomain Takeover lead (verify manually)", s


def test_severity_flows_through_parse_takeover():
    d = Path(tempfile.mkdtemp())
    (d / "takeover_x.jsonl").write_text(
        json.dumps({"host": "dangling.acme.com", "template-id": "detect-dangling-cname",
                    "info": {"name": "Dangling CNAME", "severity": "info"},
                    "matched-at": "dangling.acme.com"}) + "\n"
        + json.dumps({"host": "gone.acme.com", "template-id": "aws-bucket-takeover",
                      "info": {"name": "S3 Takeover", "severity": "high"},
                      "matched-at": "gone.acme.com"}) + "\n",
        encoding="utf-8")
    by_host = {f.subdomain: f for f in solve_takeover(d)}
    assert by_host["dangling.acme.com"].severity == "info"
    assert by_host["gone.acme.com"].severity == "high"
    assert takeover_label(by_host["dangling.acme.com"].severity).endswith("verify manually)")
    assert "confirmed" in takeover_label(by_host["gone.acme.com"].severity)


if __name__ == "__main__":
    import sys
    mod = sys.modules[__name__]
    fns = [getattr(mod, n) for n in dir(mod) if n.startswith("test_")]
    for fn in fns:
        fn()
        print(f"ok  {fn.__name__}")
    print(f"all {len(fns)} passed")
