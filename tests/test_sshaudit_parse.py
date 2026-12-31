"""Tests ssh-audit recommendation parsing."""
import sys
import json
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from prima_materia import distillation as S


def test_flatten_recs_list_of_dicts():
    recs = {
        "critical": {
            "chg": {"kex": [{"name": "diffie-hellman-group-exchange-sha256",
                             "notes": "increase modulus size to 3072 bits or larger"}]},
            "del": {"enc": [{"name": "3des-cbc", "notes": ""},
                            {"name": "arcfour", "notes": ""}]},
        },
    }
    rows = S._flatten_recs("127.0.0.1:2222", recs)
    by_alg = {r["algorithm"]: r for r in rows}
    assert "3des-cbc" in by_alg and "arcfour" in by_alg
    assert not any(r["algorithm"].startswith("{") for r in rows), "dict leaked into algorithm"
    chg = by_alg["diffie-hellman-group-exchange-sha256"]
    assert chg["action"] == "change" and chg["alg_type"] == "kex"
    assert "critical" in chg["note"] and "modulus" in chg["note"]
    assert by_alg["3des-cbc"]["action"] == "remove"


def test_flatten_recs_bare_string_fallback():
    recs = {"warning": {"del": {"mac": ["hmac-md5", "hmac-sha1-96"]}}}
    rows = S._flatten_recs("h:22", recs)
    algs = {r["algorithm"] for r in rows}
    assert algs == {"hmac-md5", "hmac-sha1-96"}
    assert all(r["alg_type"] == "mac" and r["action"] == "remove" for r in rows)


def test_sshaudit_findings_reads_file():
    tmp = tempfile.mkdtemp()
    (Path(tmp) / "sshaudit_10.0.0.9_22.json").write_text(json.dumps({
        "target": "10.0.0.9:22",
        "recommendations": {"critical": {"del": {"enc": [{"name": "blowfish-cbc", "notes": ""}]}}},
    }))
    rows = S.sshaudit_findings(Path(tmp))
    assert len(rows) == 1 and rows[0]["algorithm"] == "blowfish-cbc"
    assert rows[0]["endpoint"] == "10.0.0.9:22"


if __name__ == "__main__":
    for _n in [n for n in dir() if n.startswith("test_")]:
        globals()[_n]()
        print("PASS", _n)
    print("ok")
