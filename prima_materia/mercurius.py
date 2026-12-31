#!/usr/bin/env python3
"""LinkThief: LinkedIn-to-email enumeration via a search provider."""
from __future__ import annotations

import csv
import json
import os
import re
import time
import unicodedata
from dataclasses import dataclass, field, fields
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

try:
    import serpapi
except Exception:
    serpapi = None

from . import azoth


# Name-parser lexicon, loaded from name_lexicon.json beside this module.
_LEXICON_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                             "name_lexicon.json")


def _load_lexicon(path=_LEXICON_PATH):
    try:
        with open(path, encoding="utf-8") as fh:
            raw = json.load(fh)
    except (OSError, ValueError):
        raw = {}
    keys = ("front_title", "credential", "ambiguous", "particle",
            "particle_distinctive", "not_a_person", "conjunction")
    return {k: frozenset(raw.get(k, ())) for k in keys}


_LEX = _load_lexicon()
FRONT_TITLES = _LEX["front_title"]
CREDENTIALS = _LEX["credential"]
AMBIGUOUS = _LEX["ambiguous"]
PARTICLES = _LEX["particle"]
PARTICLES_DISTINCTIVE = _LEX["particle_distinctive"]
NOT_A_PERSON = _LEX["not_a_person"]
CONJUNCTIONS = _LEX["conjunction"]

# Letters that NFKD does not split into a base letter plus an accent.
_LETTERS = str.maketrans({"\u00f8": "o", "\u00d8": "O", "\u0142": "l",
                          "\u0141": "L", "\u0111": "d", "\u0110": "D",
                          "\u0131": "i", "\u00df": "ss", "\u00e6": "ae",
                          "\u00c6": "Ae", "\u0153": "oe", "\u0152": "Oe",
                          "\u00f0": "d", "\u00fe": "th"})
_PRONOUNS = re.compile(r"\(?\b((?:she|he|they)\s*/\s*\w+(?:\s*/\s*\w+)?)\)?", re.I)

# Patterns used when the operator does not supply --format.
DEFAULT_FORMATS = ["{first}.{last}", "{f}{last}", "{first}{last}",
                   "{first}", "{f}.{last}", "{first}{l}"]


def purify_accents(s: str) -> str:
    return "".join(c for c in unicodedata.normalize("NFKD", s.translate(_LETTERS))
                   if not unicodedata.combining(c))


def purify_for_email(s: str) -> str:
    s = purify_accents(s).lower()
    for ch in (" ", "'", "-", "."):
        s = s.replace(ch, "")
    return re.sub(r"[^a-z0-9]", "", s)


def cast_email(fmt: str, first: str, last: str, email_domain: str) -> str:
    """Render one email from a format string. Tokens: {first} {last} {f} {l}."""
    f, l = purify_for_email(first), purify_for_email(last)
    mapping = {"first": f, "last": l, "f": f[:1], "l": l[:1]}
    out = fmt
    for k, v in mapping.items():
        out = out.replace("{" + k + "}", v)
    if "@" not in out:
        out += "@" + email_domain.strip()
    return out


def coagula_emails(formats: list[str], first: str, last: str,
               email_domain: str) -> list[str]:
    """Render every format for one name, de-duplicated, order preserved."""
    out: list[str] = []
    seen: set[str] = set()
    for fmt in formats:
        try:
            e = cast_email(fmt, first, last, email_domain)
        except Exception:  # noqa: BLE001
            continue
        if e and e not in seen:
            seen.add(e)
            out.append(e)
    return out


@dataclass
class Ore:
    url: str
    title: str = ""
    snippet: str = ""
    extensions: tuple[str, ...] = ()   # short facts shown above the snippet
    source: str = ""                   # result source line


@dataclass
class Name:
    first: str = ""
    last: str = ""
    alt_last: str = ""     # last name if the words before it are middle names
    titles: list[str] = field(default_factory=list)   # removed from the name
    doubts: list[str] = field(default_factory=list)   # each one means 'review'
    notes: list[str] = field(default_factory=list)
    rejected: str = ""     # why no name could be formed
    other_name: str = ""   # nickname or former name
    pronouns: str = ""

    @property
    def category(self) -> str:
        if self.rejected:
            return "rejected"
        if self.doubts:
            return "review"
        if self.titles:
            return "credential"
        return "obfuscated" if len(self.last) == 1 else "clean"

    @property
    def reason(self) -> str:
        if self.rejected:
            return self.rejected
        out = list(self.doubts)
        if self.alt_last:
            out.append("multi-word last name, may include a middle name")
        out += self.notes
        if len(self.last) == 1:
            out.append("single-letter last name")
        if self.titles:
            out.append("removed: " + ", ".join(self.titles))
        return "; ".join(out)


@dataclass
class Distillate:
    category: str          # clean | obfuscated | credential | review | rejected
    linkedin_url: str
    parsed_first: str = ""
    parsed_last: str = ""
    titles: str = ""
    other_name: str = ""
    pronouns: str = ""
    name_source: str = ""  # title | slug
    job_title: str = ""
    company: str = ""
    location: str = ""
    experience: str = ""
    education: str = ""
    followers: str = ""
    connections: str = ""
    public_email: str = ""  # address printed in the result, not generated
    headline: str = ""     # role/company text from the result title
    about: str = ""        # result snippet
    attempted_emails: str = ""
    alt_emails: str = ""       # tagged, unverified alternates
    name_candidates: str = ""  # recovered surname guesses + emails
    raw_title: str = ""        # verbatim SERP title
    reason: str = ""


def distill_slug(url: str) -> str:
    """Extract the <slug> from linkedin.com/in/<slug>."""
    m = re.search(r"linkedin\.com/in/([^/?#]+)", url, re.IGNORECASE)
    return unquote(m.group(1)) if m else ""


def _canon_profile_key(url: str) -> str:
    """Dedup key for a profile URL: the normalized /in/ slug."""
    m = re.search(r"/in/([^/?#]+)", url, re.I)
    return azoth._norm(unquote(m.group(1))) if m else url


# Canonical profile-URL recovery (provenance + de-duplication only).
PROFILE_URL = re.compile(r"https?://(?:[\w-]+\.)*linkedin\.com/in/[^/?#\s&]+", re.I)


def _profile_in(text: str) -> str:
    """First canonical /in/ URL inside text (percent-encoding undone), or ''."""
    if not text:
        return ""
    m = PROFILE_URL.search(unquote(text))
    return m.group(0) if m else ""


def _profile_from_crumb(displayed: str) -> str:
    """Rebuild a profile URL from a displayed breadcrumb."""
    if not displayed or "linkedin.com" not in displayed.lower():
        return ""
    crumb = displayed.replace("\u203a", "/").replace(" ", "").rstrip(".\u2026")
    crumb = re.sub(r"^https?://", "", crumb, flags=re.I)
    cut = crumb.lower().index("linkedin.com")
    host = crumb[:cut] + "linkedin.com"
    rest = crumb[cut + len("linkedin.com"):]
    if not rest.strip("/"):
        return ""
    path = rest if rest.lower().startswith("/in/") else "/in/" + rest.lstrip("/")
    return _profile_in("https://" + host + path)


def revive_profile_url(result: dict, *, resolve: bool = False,
                        session=None) -> str:
    """Recover a canonical https://<host>/in/<slug> URL from one search result."""
    wrapper = ""
    for key in ("link", "redirect_link", "about_page_link"):
        raw = (result.get(key) or "").strip()
        if not raw:
            continue
        wrapper = wrapper or raw
        if hit := _profile_in(raw):
            return hit
        for values in parse_qs(urlparse(raw).query).values():
            for value in values:
                if hit := _profile_in(value):
                    return hit
    if hit := _profile_from_crumb(result.get("displayed_link") or ""):
        return hit
    if resolve and session and wrapper:
        try:
            return _profile_in(session.get(wrapper, timeout=10,
                                           allow_redirects=True).url)
        except Exception:  # noqa: BLE001
            return ""
    return ""


def _has_digit(tok: str) -> bool:
    return any(c.isdigit() for c in tok)


def _key(tok: str) -> str:
    """Comparable form of a name token."""
    return re.sub(r"[^a-z0-9-]", "", purify_accents(tok).lower()).strip("-")


def _is_credential(key: str) -> bool:
    return key in CREDENTIALS or key.split("-")[0] in CREDENTIALS - AMBIGUOUS


def _conjunction_fold(keys: list[str], toks: list[str]) -> int | None:
    """Index of a surname-joining conjunction, else None."""
    for j in range(1, len(keys) - 1):
        if (keys[j] in CONJUNCTIONS and len(keys[j - 1]) > 1 and len(keys[j + 1]) > 1
                and toks[j] == toks[j].lower()):
            return j
    return None


def _apos_prefix(orig: str) -> bool:
    """True if the raw token is an apostrophe surname prefix."""
    o = (orig or "").strip().lower().replace("\u2019", "'")
    return o in {"d'", "l'", "o'", "dell'", "'s", "'t"}


def _leads_surname(key: str, orig: str, mixed_case: bool) -> bool:
    """True if this leading middle token is a surname-binding prefix."""
    if _apos_prefix(orig):
        return True
    if key not in PARTICLES:
        return False
    if key in PARTICLES_DISTINCTIVE or not mixed_case:
        return True
    return orig == orig.lower()


def solve_name(tokens: list[str]) -> Name:
    """Turn name tokens into a classified Name."""
    toks = [t for t in tokens if _key(t)]
    titles: list[str] = []
    doubts: list[str] = []
    while toks and _key(toks[0]) in FRONT_TITLES:
        titles.append(toks.pop(0))
    if not toks:
        return Name(rejected="no name tokens", titles=titles)

    text = "".join(toks)
    mixed_case = not text.isupper() and not text.islower()
    end = len(toks)
    for i in range(1, len(toks)):
        key = _key(toks[i])
        acronym = mixed_case and len(key) > 1 and toks[i].isupper()
        if toks[i].rstrip().endswith("+"):   # CompTIA-style cert
            end = i
            break
        if _is_credential(key):
            if key == "v" and i == 1:          # initial, not a credential
                continue
            if key in AMBIGUOUS and not acronym:
                if i < 2 or i < len(toks) - 1:
                    continue
                doubts.append(f"'{toks[i]}' may be a credential or part of the name")
                if mixed_case:
                    continue
            elif key in AMBIGUOUS and i == 1:
                continue
        elif acronym and i >= 2 and i == len(toks) - 1 and len(key) <= 5:
            doubts.append(f"removed unknown title '{toks[i]}'")
        else:
            continue
        end = i
        break
    titles += toks[end:]
    keys = [_key(t) for t in toks[:end]]

    if any(_has_digit(k) for k in keys):
        return Name(rejected="name contains digit(s) / serial", titles=titles)
    if any(k in NOT_A_PERSON for k in keys):
        return Name(rejected="looks like a business or page, not a person",
                    titles=titles)
    if len(keys) < 2:
        return Name(rejected="insufficient name tokens after cleanup", titles=titles)

    first = keys[0]
    # middle tokens paired with their original case
    mids = [(keys[i], toks[i]) for i in range(1, len(keys) - 1)
            if len(keys[i]) > 1 or _apos_prefix(toks[i])]
    middle = [k for k, _ in mids]
    conj = _conjunction_fold(keys, toks)
    if conj is not None:
        last = " ".join(keys[1:])
        alt_last = ""
    elif mids and _leads_surname(mids[0][0], mids[0][1], mixed_case):
        last = " ".join(middle + [keys[-1]])
        alt_last = ""
        if not [w for w in last.split() if len(w) > 1 and w not in PARTICLES]:
            doubts.append("no surname left after removing name particles")
    elif middle:
        last = keys[-1]
        alt_last = " ".join(middle + [keys[-1]])
    else:
        last = keys[-1]
        alt_last = ""
    if len(first) == 1:
        doubts.append("single-letter first name")
    return Name(first, last, alt_last, titles, doubts)


def assay_slug(slug: str) -> Name:
    """Classify a LinkedIn URL slug."""
    if not slug:
        return Name(rejected="empty slug")
    tokens = [t for t in slug.lower().strip().split("-") if t]
    if len(tokens) > 2 and _has_digit(tokens[-1]) and tokens[-1] not in CREDENTIALS:
        tokens = tokens[:-1]                          # LinkedIn serial
    return solve_name(tokens)


def _slug_id_kind(slug: str) -> str:
    """Label for a hyphenated slug's trailing public-ID shape, or '' if unclear."""
    s = (slug or "").rstrip("/").lower()
    if "-" not in s:
        return ""
    tail = s.split("-")[-1]
    if tail.isdigit() and len(tail) <= 3:
        return "slug disambiguator digit (custom handle)"
    if (len(tail) >= 5 and any(c.isdigit() for c in tail)
            and any(c.isalpha() for c in tail)):
        return "slug auto-generated id (no custom URL)"
    return ""


def assay_name(name: str) -> Name:
    """Classify a display name such as 'Dr. Jane (Janie) Smith, MD, PhD'."""
    name = name.translate(str.maketrans("\u2019\u2018\u201c\u201d\uff0c",
                                         "''\"\","))
    if re.search(r"'s\s+(post|activity)\b", name, re.I):
        return Name(rejected="result is a post, not a profile")
    pronouns = ""
    if m := _PRONOUNS.search(name):
        pronouns = m.group(1)
        name = name[:m.start()] + " " + name[m.end():]
    base, _, after = name.partition(",")
    after = re.sub("(\\.\\.\\.|\u2026)\\s*$", "", after).strip(" ,")

    titles: list[str] = []
    others: list[str] = []

    def take(m: re.Match) -> str:
        inner = next(g for g in m.groups() if g is not None).strip()
        is_title = any(_is_credential(_key(t)) for t in re.split(r"[\s,/]+", inner))
        if inner:
            (titles if is_title else others).append(inner)
        return " "

    base = re.sub(r"\(([^)]*)\)|\"([^\"]*)\"|(?<!\w)'([^']+)'(?!\w)", take, base)
    base = re.sub(r"\bPh\.?\s+D\b\.?", "PhD", base, flags=re.I)
    base = re.sub(r"\.(?=[^\W\d_]{3})", ". ", base)     # 'J.Smith' -> 'J. Smith'
    truncated = bool(re.search("(\\.\\.\\.|\u2026)\\s*$", base))
    tokens = base.replace("/", " ").split()

    reversed_name = False
    if len(tokens) == 1 and after:                    # 'Smith, John'
        given = [t for t in re.split(r"[\s,]+", after) if t]
        if given and not _is_credential(_key(given[0])):
            tokens, after, reversed_name = [given[0], *tokens, *given[1:]], "", True

    result = solve_name(tokens)
    result.titles += titles + [t.strip() for t in after.split(",") if t.strip()]
    result.other_name, result.pronouns = "; ".join(others), pronouns
    if reversed_name:
        result.doubts.append("read as 'Last, First'")
    if truncated:
        result.doubts.append("name cut off by Google")
    return result


def solve_title(title: str) -> tuple[str, str]:
    """Split a LinkedIn result title into (name, headline)."""
    if not title:
        return ("", "")
    head = re.split("\\s*[|\u00b7]\\s*", title)[0].strip()  # drop '| LinkedIn' tail
    head = re.sub(r"^\(\d+\)\s*", "", head)                # drop notif count
    parts = [p.strip() for p in re.split("\\s+[-\u2013\u2014]\\s+", head) if p.strip()]
    if not parts:
        return ("", "")
    return (parts[0], " - ".join(parts[1:]))


def _same_company(a: str, b: str) -> bool:
    a, b = (re.sub(r"[^a-z0-9]", "", purify_accents(x).lower()) for x in (a, b))
    return bool(a and b) and (a in b or b in a)


def distill_profile(hit: Ore, headline: str, business: str) -> dict[str, str]:
    """Pull the profile facts printed in a result into named fields."""
    facts = [p.strip() for e in hit.extensions for p in e.split(" \u00b7 ") if p.strip()]
    text = " \u00b7 ".join([hit.source, *facts, hit.snippet])
    out: dict[str, str] = {}
    for label in ("Experience", "Education", "Location"):
        if m := re.search(f"\\b{label}:\\s*([^\\s\u00b7.\u2026][^\u00b7]*)", text):
            value = m.group(1).strip()
            # Keep a trailing '...' on text that was cut short.
            out[label.lower()] = (value if re.search("(\\.\\.\\.|\u2026)$", value)
                                  else value.rstrip(" ."))
    for label in ("followers", "connections"):
        if m := re.search(rf"(\d[\d.,]*[KM]?\+?)\s+{label}\b", text, re.I):
            out[label] = m.group(1)
    if m := re.search(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", text):
        out["public_email"] = m.group(0)

    # The line above the snippet: 'Location / Role / Company'.
    line = [p for p in facts
            if ":" not in p and not re.search(r"\b(followers|connections)\b", p, re.I)]
    if len(line) in (2, 3):
        out["location"] = line[0]
        out["company"] = line[-1]
        if len(line) == 3:
            out["job_title"] = line[1]

    cut_off = bool(re.search("(\\.\\.\\.|\u2026)$", headline))
    clean = headline.rstrip(" .\u2026")
    if clean.endswith(" at"):                         # 'Role at ...'
        role, company = clean[:-3], ""
    elif " at " in clean:
        role, company = clean.rsplit(" at ", 1)
    elif " - " in clean:
        role, company = clean.rsplit(" - ", 1)
    elif _same_company(clean, business):
        role, company = "", clean
    else:
        role, company = "", ""                        # role or company? unknown
    if role:
        out.setdefault("job_title", role)
    if company and not cut_off:
        out.setdefault("company", company)
    return out


def coagula_rows(hits: list[Ore], formats: list[str], email_domain: str,
               business: str = "") -> list[Distillate]:
    rows: list[Distillate] = []
    for h in hits:
        raw_name, headline = solve_title(h.title)
        name = assay_name(raw_name) if raw_name else Name(rejected="no name in title")
        by_slug = assay_slug(distill_slug(h.url))
        source = "title" if raw_name else ""
        if name.category == "rejected" and by_slug.category != "rejected":
            by_slug.other_name, by_slug.pronouns = name.other_name, name.pronouns
            name, source = by_slug, "slug"
        elif name.alt_last and (by_slug.first, by_slug.last) == (name.first,
                                                                 name.alt_last):
            name.last, name.alt_last = name.alt_last, ""
            name.notes.append("middle name dropped, profile URL agrees")
        elif (source == "title" and by_slug.category != "rejected"
              and not name.alt_last
              and (by_slug.first, by_slug.last) != (name.first, name.last)):
            name.doubts.append("title/slug name mismatch")
        id_note = _slug_id_kind(distill_slug(h.url))
        if id_note:
            name.notes.append(id_note)
        row = Distillate(category=name.category, linkedin_url=h.url,
                       parsed_first=name.first, parsed_last=name.last,
                       titles="; ".join(name.titles), other_name=name.other_name,
                       pronouns=name.pronouns, name_source=source,
                       headline=headline, about=h.snippet, reason=name.reason,
                       raw_title=h.title,
                       **distill_profile(h, headline, business))
        if name.category != "rejected":
            if name.last:
                row.attempted_emails = ";".join(dict.fromkeys(
                    coagula_emails(formats, name.first, name.last, email_domain)))
            alts: list[str] = []
            if name.alt_last and name.alt_last != name.last:
                alts += coagula_emails(formats, name.first, name.alt_last, email_domain)
            if (source == "title" and by_slug.category != "rejected"
                    and by_slug.last and len(by_slug.last) > 1
                    and (by_slug.first, by_slug.last) != (name.first, name.last)):
                alts += coagula_emails(formats, by_slug.first, by_slug.last, email_domain)
            row.alt_emails = ";".join(dict.fromkeys(e for e in alts if e))
            if name.category == "obfuscated":
                cands = azoth.revive_candidates(
                    name.first, distill_slug(h.url),
                    surnames=azoth.imbibe_name_dict("surname"),
                    firstnames=azoth.imbibe_name_dict("first"),
                    credentials=CREDENTIALS)
                blocks = []
                for c in cands:
                    ce = coagula_emails(formats, c.first, c.surname, email_domain)
                    blocks.append(f"{c.first} {c.surname} ({c.confidence}) -> "
                                  + ", ".join(ce))
                row.name_candidates = " | ".join(blocks)
        rows.append(row)
    # De-duplicate on the canonical URL when present, else on name + company.
    out: list[Distillate] = []
    seen_keys: set = set()
    for r in rows:
        key = (_canon_profile_key(r.linkedin_url) if "/in/" in r.linkedin_url
               else (r.parsed_first, r.parsed_last, r.company))
        if key in seen_keys:
            continue
        seen_keys.add(key)
        out.append(r)
    return out


CSV_COLUMNS = [f.name for f in fields(Distillate)]

_CAT_ORDER = {"clean": 0, "obfuscated": 1, "credential": 2, "review": 3,
              "rejected": 4}


def _csv_safe(value: str) -> str:
    """Keep a spreadsheet from running search-result text as a formula."""
    return "'" + value if value.startswith(("=", "+", "-", "@")) else value


def fix_csv(rows: list[Distillate], csv_path: Path) -> None:
    ordered = sorted(rows, key=lambda r: (_CAT_ORDER.get(r.category, 9),
                                          r.parsed_last, r.parsed_first,
                                          r.linkedin_url))
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=CSV_COLUMNS)
        w.writeheader()
        for r in ordered:
            w.writerow({k: _csv_safe(getattr(r, k)) for k in CSV_COLUMNS})


def fix_email_list(rows: list[Distillate], path: Path) -> int:
    """Write every generated address once, grouped by category."""
    ignite: set[str] = set()
    review: set[str] = set()
    alt: set[str] = set()
    for r in rows:
        (review if r.category == "review" else ignite).update(
            e for e in r.attempted_emails.split(";") if e)
        alt.update(e for e in r.alt_emails.split(";") if e)
    emails = sorted(ignite) + sorted(review - ignite)
    alt_only = sorted(alt - ignite - review)
    obf = [r for r in rows if r.name_candidates]
    with open(path, "w", encoding="utf-8") as f:
        f.writelines(e + "\n" for e in emails)
        if alt_only:
            f.write("\n# alternate candidates (unverified: middle-name or "
                    "title-vs-slug divergence)\n")
            f.writelines(e + "\n" for e in alt_only)
        if obf:
            f.write("\n# obfuscated profiles -- recovered surname candidates "
                    "(UNVERIFIED, ranked high->low; confirm by eye before use, "
                    "do NOT auto-send a guessed surname)\n")
            for r in obf:
                f.write(f"#   {r.raw_title or r.linkedin_url}\n")
                f.write(f"#     {r.name_candidates}\n")
    return len(emails)


def forge_client(api_key: str):
    return serpapi.Client(api_key=api_key) if serpapi is not None else None


def divine_with_backoff(client, params: dict, max_retries: int = 4) -> dict:
    """Call client.search, retrying with exponential backoff on 503 / rate limits."""
    delay = 2.0
    for attempt in range(max_retries + 1):
        try:
            res = client.search(params)
            err = res.get("error") or "" if hasattr(res, "get") else ""
            if err and any(s in err.lower()
                           for s in ("503", "rate", "too many", "temporarily")):
                raise RuntimeError(err)
            return res
        except Exception as e:  # noqa: BLE001
            if attempt >= max_retries:
                print(f"[LinkThief] SerpAPI still failing after {max_retries} "
                      f"retries ({e}); stopping pagination early")
                return {}
            print(f"[LinkThief] SerpAPI throttled/error ({e}); backing off "
                  f"{delay:.0f}s (retry {attempt + 1}/{max_retries})")
            time.sleep(delay)
            delay *= 2
    return {}


def distill_ore(r: dict) -> Ore:
    """Build an Ore from one SerpAPI organic result."""
    rich = r.get("rich_snippet") or {}
    ext = [str(e) for part in ("top", "bottom")
           for e in (rich.get(part) or {}).get("extensions") or []]
    return Ore(url=revive_profile_url(r) or (r.get("link") or "").strip(),
               title=(r.get("title") or "").strip(),
               snippet=(r.get("snippet") or "").strip(),
               extensions=tuple(ext),
               source=f"{r.get('source') or ''} \u00b7 {r.get('displayed_link') or ''}")


def divine_linkedin(business: str, api_key: str, max_results: int,
                    sleep_s: float, ledger=None, country: str = "us",
                    raw: list[dict] | None = None) -> list[Ore]:
    """Return unique linkedin.com/in/ hits for a business, gated by the ledger."""
    if serpapi is None:
        raise RuntimeError("serpapi not installed")
    client = forge_client(api_key)
    query = f'site:linkedin.com/in "{business}"'
    from .tally import BudgetExceeded
    capped = ledger is not None and ledger.caps.get("serpapi") is not None
    seen: set[str] = set()
    hits: list[Ore] = []
    searches = 0
    # max_results <= 0 means no cap; a high backstop guards against runaway.
    for start in range(0, max_results if max_results > 0 else 100000, 10):
        if ledger is not None and not ledger.gate("serpapi", 1):
            print("[LinkThief] serpapi budget reached (held by policy), "
                  "stopping pagination")
            break
        print(f"[+] (linkedin) offset {start}")
        params = {"engine": "google", "q": query, "start": start, "num": 10,
                  "hl": "en", "gl": country}
        results = divine_with_backoff(client, params)
        if results:
            searches += 1
            if capped:
                try:
                    ledger.record("serpapi", 1, kind="estimated",
                                  note=f"LinkThief {business}")
                except BudgetExceeded as e:
                    print(f"[LinkThief] {e}")
                    break
        organic = results.get("organic_results", []) if hasattr(results, "get") else []
        if not organic:
            break
        for r in organic:
            hit = distill_ore(r)
            if "linkedin.com/in/" in hit.url and hit.url not in seen:
                seen.add(hit.url)
                hits.append(hit)
                if raw is not None:
                    raw.append(r)
        time.sleep(sleep_s)
    if ledger is not None and searches and not capped:
        try:
            ledger.record("serpapi", searches, kind="estimated",
                          note=f"LinkThief {business}")
        except Exception as e:  # noqa: BLE001
            print(f"[LinkThief] serpapi credit not recorded: {e}")
    return hits


def glean_via_seam(business: str, provider_cfg, max_results: int = 100,
                  ledger=None) -> list[Ore]:
    """Fallback LinkedIn discovery through the shared provider seam."""
    from . import oracle as _orc
    if provider_cfg is None:
        return []
    active = _orc.active_oracle(provider_cfg)
    if not active:
        return []
    if ledger is not None and not ledger.gate(active, 1):
        print(f"[LinkThief] {active} budget reached (held by policy)")
        return []

    def _meter(name, n):
        if ledger is None:
            return
        try:
            ledger.record(name, n, kind="estimated",
                          note=f"{name} LinkThief {business}")
        except Exception as e:  # noqa: BLE001
            print(f"[LinkThief] {e}")

    query = f'site:linkedin.com/in "{business}"'
    seen: set[str] = set()
    hits: list[Ore] = []
    for r in _orc.divine(query, provider_cfg,
                        max_results=(max_results if max_results > 0 else 1000),
                        on_call=_meter):
        link = (r.get("link") or "").strip()
        canon = revive_profile_url({"link": link}) or link
        if "linkedin.com/in/" in canon and canon not in seen:
            seen.add(canon)
            hits.append(Ore(url=canon, title=r.get("title", ""),
                            snippet=r.get("snippet", "")))
    return hits


def unveil_company_url(domain: str, api_key: str, business: str = "",
                         sleep_s: float = 2.0, assume_yes: bool = False,
                         ledger=None) -> str:
    """Discover the linkedin.com/company page URL from a domain, with a prompt."""
    if serpapi is None:
        return ""
    if ledger is not None and not ledger.gate("serpapi", 1):
        print("[LinkThief] serpapi budget reached (held by policy); "
              "skipping company-URL discovery")
        return ""
    client = forge_client(api_key)
    query = f"{business} {domain} linkedin.com".strip() if business \
        else f"{domain} linkedin.com"
    results = divine_with_backoff(
        client, {"engine": "google", "q": query, "start": 0, "num": 10})
    if ledger is not None:
        try:
            ledger.record("serpapi", 1, kind="estimated",
                          note=f"company-url {domain}")
        except Exception as e:  # noqa: BLE001
            print(f"[LinkThief] serpapi credit not recorded (company-url): {e}")
    organic = results.get("organic_results", []) if hasattr(results, "get") else []
    slug = ""
    for r in organic:
        link = (r.get("link") or "").strip()
        m = re.search(r"linkedin\.com/company/([^/?#]+)", link, re.I)
        if m:
            slug = m.group(1).strip("/")
            break
    if not slug:
        print(f"[LinkThief] no linkedin.com/company/<slug> found for {domain}")
        return ""
    canonical = f"https://www.linkedin.com/company/{slug}/"
    print(f"[LinkThief] discovered LinkedIn company page: {canonical}")
    if not assume_yes:
        try:
            from .aspect import is_unattended
            if is_unattended():
                print("[LinkThief] unattended run, discovered company URL "
                      "skipped (no operator to confirm).")
                return ""
        except Exception:  # noqa: BLE001
            pass
        try:
            ans = input("  Use this LinkedIn company URL? [Y/n]: ").strip().lower()
        except EOFError:
            ans = "y"
        if ans in ("n", "no"):
            print("[LinkThief] discovered company URL declined.")
            return ""
    return canonical


def transmute(business: str, email_domain: str, email_format: str, api_key: str,
            outdir, max_results: int = 0, sleep_s: float = 2.0,
            country: str = "us", ledger=None, provider_cfg=None) -> Path:
    """Run LinkThief end to end and return the CSV path."""
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    formats = [email_format] if email_format else list(DEFAULT_FORMATS)
    raw: list[dict] = []
    if api_key and serpapi is not None:
        hits = divine_linkedin(business, api_key, max_results, sleep_s,
                               ledger=ledger, country=country, raw=raw)
    else:
        hits = glean_via_seam(business, provider_cfg, max_results, ledger=ledger)
    print(f"[LinkThief] {len(hits)} unique LinkedIn URLs")
    rows = coagula_rows(hits, formats, email_domain, business)
    safe = re.sub(r"[^\w.-]+", "_", business).strip("_") or "business"
    csv_path = outdir / f"linkthief_{safe}.csv"
    fix_csv(rows, csv_path)
    emails_path = outdir / f"linkthief_{safe}_emails.txt"
    n = fix_email_list(rows, emails_path)

    raw_path = outdir / f"linkthief_{safe}_raw.json"
    raw_path.write_text(json.dumps(raw, indent=2, ensure_ascii=False),
                        encoding="utf-8")

    counts: dict[str, int] = {}
    for r in rows:
        counts[r.category] = counts.get(r.category, 0) + 1
    print(f"[LinkThief] categories: {counts}")
    print(f"[LinkThief] CSV: {csv_path}")
    print(f"[LinkThief] email list ({n}): {emails_path}")
    print(f"[LinkThief] raw results: {raw_path}")
    return csv_path


def conjure_business(config_default: str = "") -> str:
    """Return the business name as it appears on LinkedIn."""
    from .aspect import answer, is_unattended
    if is_unattended():
        return (config_default or "").strip() or answer("email_business", "")
    try:
        return input("Business name (exact, as it appears on LinkedIn): ").strip()
    except EOFError:
        return ""


def conjure_email_format(default: str = "{first}.{last}") -> str:
    """Ask the operator for the client's email format."""
    print("\nEmail format for this client. Tokens: {first} {last} {f} {l}")
    print("  examples: {f}{last} -> jsmith   {first}.{last} -> john.smith")
    print(f"  (press Enter for the most common default: {default})")
    from .aspect import answer, is_unattended
    if is_unattended():
        return answer("email_format", default)
    try:
        ans = input("Email format: ").strip()
    except EOFError:
        ans = ""
    return ans or default
