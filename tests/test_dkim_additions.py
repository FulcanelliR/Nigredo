"""Tests for DKIM selector generation, loading, and message recovery."""
import datetime

from prima_materia import dkim


def test_generator_is_bounded_and_deterministic():
    got = dkim.generate_dated_selectors(2005, 2007)
    assert len(got) == 3 * len(dkim._DATED_PATTERNS)
    assert got == dkim.generate_dated_selectors(2005, 2007)  # deterministic
    assert "s2006" in got and "dk1024-2005" in got


def test_generator_extends_through_next_year():
    nxt = datetime.date.today().year + 1
    got = dkim.generate_dated_selectors()
    assert f"{nxt}" in got and f"s{nxt}" in got


def test_mailfail_and_nigredo_lists_are_separate():
    mailfail = dkim.imbibe_selectors("dkim_selectors.txt", include_generated=False)
    ours = dkim.imbibe_selectors("dkim_selectors_nigredo.txt", include_generated=False)
    for s in ("kl", "kl1", "kl2", "km1", "km2", "km3", "km4", "kt1", "kt2",
              "ks1", "ks2"):
        assert s in ours, s
        assert s not in mailfail, s


def test_default_load_merges_both_then_generated():
    base = dkim.imbibe_selectors(include_generated=False)
    full = dkim.imbibe_selectors(include_generated=True)
    assert "zoho" in base and "kl" in base
    assert base.index("zoho") < base.index("kl")
    assert set(base) <= set(full)
    assert len(full) > len(base)
    assert len(full) == len(set(full))


def test_selectors_from_message_recovers_s_and_d():
    raw = (
        "From: a@example.com\r\n"
        "DKIM-Signature: v=1; a=rsa-sha256; d=Example.com; s=sel1;\r\n"
        " h=from:to; bh=abc; b=xxxxx\r\n"
        "X-Google-DKIM-Signature: v=1; d=1e100.net; s=rand9z; b=yyyyy\r\n"
        "Subject: hi\r\n\r\nbody\r\n"
    )
    pairs = dkim.selectors_from_message(raw)
    assert ("sel1", "example.com") in pairs       # d= lower-cased
    assert ("rand9z", "1e100.net") in pairs        # X-Google-DKIM-Signature too


def test_selectors_from_message_dedups_and_handles_none():
    raw = (
        "DKIM-Signature: d=x.com; s=dup\r\n"
        "DKIM-Signature: d=x.com; s=dup\r\n\r\nbody"
    )
    assert dkim.selectors_from_message(raw) == [("dup", "x.com")]
    assert dkim.selectors_from_message("Subject: none\r\n\r\nbody") == []


if __name__ == "__main__":
    for _n in list(globals()):
        if _n.startswith("test_"):
            globals()[_n]()
    print("test_dkim_additions: all passed")
