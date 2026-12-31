"""The RAM spray-password generator: small, high-yield, no per-user guesses."""
import datetime
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from prima_materia import spray_wordlist as sw  # noqa: E402


def test_spray_list_is_small_deduped_and_high_yield():
    pw = sw.build_spray_passwords("acme.com", when=datetime.date(2026, 1, 15),
                                  limit=30)
    assert len(pw) <= 30, len(pw)
    assert len(pw) == len(set(pw)), "must be deduped"
    assert "Password1" in pw
    # current season (January -> Winter) with the current year, all forms
    assert "Winter2026" in pw
    assert "Winter2026!" in pw
    assert "Winter26" in pw
    # company token derived from the domain
    assert "Acme2026" in pw
    # a per-user "password = email" must never be a spray constant
    assert not any("@" in p for p in pw), pw


def test_spray_list_month_season_company_from_name():
    pw = sw.build_spray_passwords("Acme Corp", when=datetime.date(2026, 7, 4),
                                  limit=40)
    assert "July2026" in pw          # current month
    assert "Summer2026!" in pw       # July -> Summer, with the symbol variant
    assert "Acme2026" in pw          # first word of "Acme Corp"


def test_write_emits_ram_passwords_file(tmp_path=None):
    import tempfile
    d = tempfile.mkdtemp()
    p = sw.write_spray_passwords(d, "acme.com",
                                 when=datetime.date(2026, 3, 1), limit=25)
    assert p.endswith("ram_passwords.txt")
    lines = [l for l in open(p, encoding="utf-8").read().splitlines() if l]
    assert 0 < len(lines) <= 25
    assert "Spring2026" in lines


if __name__ == "__main__":
    test_spray_list_is_small_deduped_and_high_yield()
    test_spray_list_month_season_company_from_name()
    test_write_emits_ram_passwords_file()
    print("ok: spray wordlist generator")
