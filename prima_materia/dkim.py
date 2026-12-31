"""DKIM selector brute-forcer."""
from __future__ import annotations

import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path

@dataclass
class DkimHit:
    domain: str
    selector: str
    fqdn: str
    record: str
    version: str = ""
    key_type: str = ""
    has_public_key: bool = False
    revoked: bool = False

def _tags(record: str) -> dict[str, str]:
    """Parse a DKIM TXT record's semicolon-separated tag=value pairs."""
    tags: dict[str, str] = {}
    for part in record.split(";"):
        part = part.strip()
        if "=" in part:
            k, _, v = part.partition("=")
            tags[k.strip().lower()] = v.strip()
    return tags

def looks_like_dkim(record: str) -> bool:
    """True if a TXT string is plausibly a DKIM key record."""
    if not record:
        return False
    tags = _tags(record)
    v = tags.get("v", "").upper()

    if v == "DKIM1":
        return True
    if v:
        return False
    if "k" in tags and "p" in tags:
        return True
    return False

def solve_dkim(domain: str, selector: str, fqdn: str, record: str) -> DkimHit:
    tags = _tags(record)
    p = tags.get("p")
    return DkimHit(
        domain=domain,
        selector=selector,
        fqdn=fqdn,
        record=record,
        version=tags.get("v", ""),
        key_type=tags.get("k", ""),
        has_public_key=bool(p),
        revoked=("p" in tags and not p),
    )

def _query_txt(fqdn: str, lifetime: float = 3.0) -> list[str]:
    """Return TXT strings at fqdn, or [] if none."""
    import dns.resolver

    try:
        resolver = dns.resolver.Resolver()
        resolver.lifetime = lifetime
        answers = resolver.resolve(fqdn, "TXT")
    except Exception:
        return []
    out: list[str] = []
    for rdata in answers:
        try:
            joined = "".join(
                s.decode() if isinstance(s, bytes) else str(s)
                for s in rdata.strings
            )
        except AttributeError:
            joined = str(rdata).strip('"')
        out.append(joined)
    return out

def _check_selector(domain: str, selector: str, lifetime: float) -> DkimHit | None:
    fqdn = f"{selector}._domainkey.{domain}"
    for record in _query_txt(fqdn, lifetime=lifetime):
        if looks_like_dkim(record):
            return solve_dkim(domain, selector, fqdn, record)
    return None

def brute_dkim(domain: str, selectors: list[str], threads: int = 10,
               lifetime: float = 3.0) -> list[DkimHit]:
    """Try every selector against domain; return confirmed DKIM hits."""
    hits: list[DkimHit] = []
    with ThreadPoolExecutor(max_workers=threads) as pool:
        futures = {
            pool.submit(_check_selector, domain, sel, lifetime): sel
            for sel in selectors
        }
        for fut in as_completed(futures):
            hit = fut.result()
            if hit is not None:
                hits.append(hit)
    hits.sort(key=lambda h: h.selector)
    return hits

def _bundled_selectors_path() -> Path | None:
    """Locate the bundled dkim_selectors.txt."""
    here = Path(__file__).resolve().parent
    for cand in (here.parent / "dkim_selectors.txt",
                 here / "dkim_selectors.txt",
                 Path("dkim_selectors.txt")):
        if cand.is_file():
            return cand
    return None


def _nigredo_selectors_path() -> Path | None:
    """Locate the dkim_selectors_nigredo.txt selector list."""
    here = Path(__file__).resolve().parent
    for cand in (here.parent / "dkim_selectors_nigredo.txt",
                 here / "dkim_selectors_nigredo.txt",
                 Path("dkim_selectors_nigredo.txt")):
        if cand.is_file():
            return cand
    return None

_DATED_PATTERNS = ("{y}", "s{y}", "d{y}", "pf{y}", "dk1024-{y}")


def generate_dated_selectors(start_year: int = 2005,
                             end_year: int | None = None) -> list[str]:
    """Generate dated DKIM selectors across the year-stamped patterns."""
    if end_year is None:
        end_year = datetime.date.today().year + 1
    out: list[str] = []
    for year in range(start_year, end_year + 1):
        for pat in _DATED_PATTERNS:
            out.append(pat.format(y=year))
    return out


def imbibe_selectors(path: str | Path = "", include_generated: bool = True) -> list[str]:
    """Load DKIM selectors to brute-force."""
    if path and Path(path).is_file():
        srcs = [Path(path)]
    else:
        srcs = [p for p in (_bundled_selectors_path(), _nigredo_selectors_path())
                if p is not None]
    if not srcs:
        return []
    seen: set[str] = set()
    uniq: list[str] = []
    for src in srcs:
        for raw in src.read_text().splitlines():
            s = raw.strip()
            if not s or s.startswith("#"):
                continue
            if s.endswith("._domainkey"):
                s = s[: -len("._domainkey")]
            if s not in seen:
                seen.add(s)
                uniq.append(s)
    if include_generated:
        for s in generate_dated_selectors():
            if s not in seen:
                seen.add(s)
                uniq.append(s)
    return uniq


def selectors_from_message(raw: str) -> list[tuple[str, str]]:
    """Extract (selector, domain) pairs from a message's DKIM-Signature headers."""
    import email as _email
    import re as _re
    msg = _email.message_from_string(raw or "")
    pairs: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for name, value in msg.items():
        if "dkim-signature" not in name.lower():
            continue
        hv = " ".join(str(value).split())
        sm = _re.search(r"(?:^|;)\s*s\s*=\s*([^;\s]+)", hv)
        dm = _re.search(r"(?:^|;)\s*d\s*=\s*([^;\s]+)", hv)
        sel = sm.group(1) if sm else ""
        dom = (dm.group(1).lower() if dm else "")
        if sel and (sel, dom) not in seen:
            seen.add((sel, dom))
            pairs.append((sel, dom))
    return pairs

def purify_report(domain: str, hits: list[DkimHit]) -> str:
    lines = [f"=== DKIM selectors for {domain} ==="]
    if not hits:
        lines.append("  (no DKIM selectors found from this wordlist)")
        return "\n".join(lines) + "\n"
    for h in hits:
        status = "REVOKED (empty p=)" if h.revoked else (
            "valid key" if h.has_public_key else "present")
        ktype = f" k={h.key_type}" if h.key_type else ""
        lines.append(f"\n  selector: {h.selector}")
        lines.append(f"    name:   {h.fqdn}")
        lines.append(f"    status: {status}{ktype}")
        lines.append(f"    record: {h.record}")
    return "\n".join(lines) + "\n"
