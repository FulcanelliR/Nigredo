"""Build a short, high-probability password-spray list for RAM.

Password spraying tries ONE password across many accounts, so the list has to
be small and high-yield to stay under lockout thresholds; a big wordlist just
locks accounts. This produces a curated ~30-candidate list from the
engagement's company/domain and the current date, most-probable first.

"Password = username/email" is a per-user guess, not a spray constant, so it is
deliberately NOT in this list; run it as RAM's own username-as-password pass.
"""
from __future__ import annotations

import datetime as _dt
import os


def _season_of(month: int) -> str:
    if month in (12, 1, 2):
        return "Winter"
    if month in (3, 4, 5):
        return "Spring"
    if month in (6, 7, 8):
        return "Summer"
    return "Fall"


def _company_token(name: str) -> str:
    """Reduce a domain or company name to a bare capitalized token.

    acme.com -> Acme ; user@acme.com -> Acme ; 'Acme Corp' -> Acme
    """
    s = (name or "").strip().lower()
    if not s:
        return ""
    s = s.split("@")[-1].split("//")[-1].split("/")[0]    # email/url -> host
    if not s:                                             # e.g. a bare "@"
        return ""
    s = s.split(".")[0] if "." in s else s.split()[0]     # SLD or first word
    s = "".join(ch for ch in s if ch.isalnum())
    return s.capitalize()


def _variants(base: str, year: int) -> list[str]:
    """base + 4-digit and 2-digit year, each plain and with a '!' suffix.

    Complexity policies usually force a symbol, so the '!' forms matter.
    """
    out: list[str] = []
    for y in (str(year), f"{year % 100:02d}"):
        out += [f"{base}{y}", f"{base}{y}!"]
    return out


def build_spray_passwords(company: str = "", when: "_dt.date | None" = None,
                          limit: int = 30) -> list[str]:
    """Return an ordered, deduped spray list, most-probable first, capped."""
    when = when or _dt.date.today()
    yr = when.year
    out: list[str] = []

    season = _season_of(when.month)
    month = when.strftime("%B")
    first = when.replace(day=1)
    prev = first - _dt.timedelta(days=1)
    prev_season = _season_of(prev.month)
    prev_month = prev.strftime("%B")

    # Highest probability first: current season / month with the current year.
    out += _variants(season, yr)
    if season == "Fall":
        out += _variants("Autumn", yr)
    out += _variants(month, yr)

    # Company / company-name + year is one of the top real-world hits.
    comp = _company_token(company)
    if comp:
        out += _variants(comp, yr)
        out += [f"{comp}1", f"{comp}123"]

    # Perennials.
    out += ["Password1", "Password1!", "Password123", "Password123!",
            "Welcome1", "Welcome1!", f"Welcome{yr}", f"Welcome{yr}!"]

    # Previous period and prior year fill the tail if room remains.
    out += _variants(prev_season, yr)
    out += _variants(prev_month, yr)
    out += _variants(season, yr - 1)

    seen: set[str] = set()
    uniq: list[str] = []
    for p in out:
        if p and p not in seen:
            seen.add(p)
            uniq.append(p)
    return uniq[:limit]


def write_spray_passwords(outdir, company: str = "", when=None,
                          limit: int = 30) -> str:
    """Write the spray list to <outdir>/ram_passwords.txt; return the path."""
    pw = build_spray_passwords(company, when, limit)
    path = os.path.join(str(outdir), "ram_passwords.txt")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(pw) + ("\n" if pw else ""))
    return path
