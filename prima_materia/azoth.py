#!/usr/bin/env python3
"""Recover a hidden surname from a mashed LinkedIn vanity-URL slug."""
from __future__ import annotations

import json
import os
import re
import unicodedata
from dataclasses import dataclass

def _load_location_tags():
    """Read the location tags from name_lexicon.json beside this module."""
    p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "name_lexicon.json")
    try:
        with open(p, encoding="utf-8") as fh:
            return frozenset(json.load(fh).get("location_tag", ()))
    except (OSError, ValueError):
        return frozenset()


LOCATION_TAGS = _load_location_tags()

_DATA_FILES = {"surname": "names_surnames.txt", "first": "names_first.txt"}
_CACHE: dict[str, dict[str, int]] = {}


def _norm(s: str) -> str:
    """Lowercase, strip accents, drop everything but [a-z0-9]."""
    s = unicodedata.normalize("NFKD", s or "")
    s = "".join(c for c in s if not unicodedata.combining(c))
    return re.sub(r"[^a-z0-9]", "", s.lower())


def imbibe_name_dict(kind: str, path: str = "") -> dict[str, int]:
    """Load a bundled name list into {normalized_name: rank}."""
    if kind in _CACHE and not path:
        return _CACHE[kind]
    fname = _DATA_FILES.get(kind, "")
    if not fname and not path:
        return {}
    p = path or os.path.join(os.path.dirname(os.path.abspath(__file__)), fname)
    out: dict[str, int] = {}
    try:
        with open(p, encoding="utf-8") as f:
            rank = 0
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                name = _norm(line.split(",")[0])
                if len(name) >= 2 and name not in out:
                    out[name] = rank
                    rank += 1
    except OSError:
        out = {}
    if not path:
        _CACHE[kind] = out
    return out


@dataclass
class SurnameCandidate:
    first: str          # the first name this split pairs the surname with
    surname: str        # recovered surname (may be two words for a compound)
    tail: str           # leftover after the surname (junk: location/cred/serial)
    score: float        # higher = more confident
    via: str            # "anchored" (slug led with the known first name) |
    #                     "firstname-dict" (slug led with a different legal first)

    @property
    def confidence(self) -> str:
        if " " in self.surname:               # compound of two dictionary surnames
            return "medium"
        if not self.tail:                      # surname covered the whole remainder
            return "high" if self.via == "anchored" else "medium"
        if self.tail.isdigit() or len(self.tail) <= 2:   # serial / location / short
            return "medium" if self.via == "anchored" else "low"
        return "low"


def _is_credential_tail(tail: str, credentials: set, max_parts: int = 4,
                        max_code: int = 14) -> bool:
    """True if the tail segments into a short sequence of known credential codes."""
    if not tail or not tail.isalpha() or not credentials:
        return False
    n = len(tail)
    dp = [None] * (n + 1)           # dp[i] = fewest cred codes covering tail[:i]
    dp[0] = 0
    for i in range(1, n + 1):
        for j in range(max(0, i - max_code), i):
            if dp[j] is not None and tail[j:i] in credentials:
                cand = dp[j] + 1
                if dp[i] is None or cand < dp[i]:
                    dp[i] = cand
    return dp[n] is not None and dp[n] <= max_parts


def _tail_quality(tail: str, surnames: dict, credentials: set) -> float:
    """How acceptable the leftover after the surname is. <0 means reject."""
    if not tail:
        return 1.0
    if tail in surnames:            # a second surname -> compound name
        return 0.8
    if tail.isdigit() or tail in LOCATION_TAGS or tail in credentials:
        return 0.5
    if _is_credential_tail(tail, credentials):   # trailing stacked certs/degrees
        return 0.5
    if len(tail) <= 2:
        return 0.2
    return -1.0                     # unrecognised long tail -> not a clean split


def _rank_bonus(name: str, table: dict) -> float:
    """More common names score a little higher (0..1), as a tiebreak."""
    rank = table.get(name)
    if rank is None:
        return 0.0
    return max(0.0, 1.0 - rank / 50000.0)


def _match_surnames(rem: str, surnames: dict, credentials: set, first: str,
                    via: str) -> list[SurnameCandidate]:
    base = 3.0 if via == "anchored" else 1.5
    out: list[SurnameCandidate] = []
    for cut in range(len(rem), 1, -1):          # longest prefix first
        sur = rem[:cut]
        if sur not in surnames:
            continue
        tail = rem[cut:]
        tq = _tail_quality(tail, surnames, credentials)
        if tq < 0:
            continue
        score = (base + tq + _rank_bonus(sur, surnames)
                 + min(len(sur), 8) / 16.0)
        out.append(SurnameCandidate(first, sur, tail, round(score, 3), via))
        if tail and tail in surnames and len(tail) >= 3:    # compound surname
            comp = f"{sur} {tail}"
            cscore = base + 1.0 + _rank_bonus(sur, surnames)
            out.append(SurnameCandidate(first, comp, "", round(cscore, 3), via))
    return out


def revive_candidates(first: str, slug: str, *, surnames: dict,
                       firstnames: dict | None = None,
                       credentials: set | None = None,
                       max_candidates: int = 5) -> list[SurnameCandidate]:
    """Ranked surname guesses for a mashed slug, best first."""
    firstnames = firstnames or {}
    credentials = credentials or set()
    if not surnames:
        return []
    first_n = _norm(first)
    base = re.sub(r"\d.*$", "", _norm(slug))
    if not base:
        return []
    cands: list[SurnameCandidate] = []
    # Path A: slug leads with the known first name
    if first_n and base.startswith(first_n) and len(base) > len(first_n):
        cands += _match_surnames(base[len(first_n):], surnames, credentials,
                                 first_n, "anchored")
    # Path B: slug leads with a different first name
    if firstnames:
        for n in range(2, min(len(base), 12) + 1):
            fn = base[:n]
            if fn == first_n or fn not in firstnames:
                continue
            if first_n and first_n.startswith(fn):
                continue
            cands += _match_surnames(base[n:], surnames, credentials, fn,
                                     "firstname-dict")
    best: dict[tuple, SurnameCandidate] = {}
    for c in cands:
        key = (c.first, c.surname)
        if key not in best or c.score > best[key].score:
            best[key] = c
    return sorted(best.values(),
                  key=lambda c: (-c.score, c.surname))[:max_candidates]
