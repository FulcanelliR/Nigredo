# nigredo, a two-engine recon and active-scan orchestrator for authorized
# penetration testing.
# Copyright (C) 2026 Fulcanelli Rosetta
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, either version 3 of the License, or (at your option) any
# later version. It is distributed WITHOUT ANY WARRANTY; see the GNU AGPL for
# details <https://www.gnu.org/licenses/>.
"""Index installed SecLists and Assetnote wordlists into a size-tiered catalog."""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Dict, List, Optional

# Common Assetnote wordlists install locations
_ASSETNOTE_BASES = (
    "/usr/share/wordlists/assetnote",
    "/usr/share/assetnote",
    "/opt/assetnote",
    "/opt/assetnote-wordlists",
    str(Path.home() / ".local/share/assetnote"),
    str(Path.home() / "assetnote"),
    str(Path.home() / "wordlists/assetnote"),
)

# Size ladder, in bytes
TIER_SMALL = 60 * 1024
TIER_MEDIUM = 3 * 1024 * 1024


def find_assetnote_base(configured: str = "") -> Optional[str]:
    """Return the Assetnote wordlists root if found, else None."""
    env = os.environ.get("NIGREDO_ASSETNOTE_BASE") or os.environ.get("ASSETNOTE_BASE") or ""
    cands = ([configured] if configured else []) + ([env] if env else []) + list(_ASSETNOTE_BASES)
    for base in cands:
        if base and Path(base).is_dir():
            return base
    return None


def _seclists_web_content() -> Optional[Path]:
    try:
        from .apparatus import find_seclists_base
        base = find_seclists_base()
    except Exception:  # noqa: BLE001
        base = None
    if not base:
        return None
    wc = Path(base) / "Discovery" / "Web-Content"
    return wc if wc.is_dir() else None


def resolve_list(cand: str, assetnote_base: str = "") -> str:
    """Resolve a candidate list to an absolute path, SecLists then Assetnote."""
    # SecLists Web-Content
    wc = _seclists_web_content()
    if wc is not None:
        hit = _glob_best(wc, cand)
        if hit:
            return hit
    # Assetnote tree
    ab = find_assetnote_base(assetnote_base)
    if ab:
        name = Path(cand).name
        hit = _glob_best(Path(ab), "**/" + name if "*" not in name else "**/" + name)
        if hit:
            return hit
    return ""


def _glob_best(root: Path, cand: str) -> str:
    """Smallest file under root matching cand (a relative path or glob)."""
    try:
        if "*" in cand:
            matches = sorted(root.glob(cand), key=lambda p: _safe_size(p))
            matches = [m for m in matches if m.is_file()]
            return str(matches[0]) if matches else ""
        p = root / cand
        return str(p) if p.is_file() else ""
    except OSError:
        return ""


def _safe_size(p: Path) -> int:
    try:
        return p.stat().st_size
    except OSError:
        return 1 << 62


# Generic content-discovery ladder by tier
_LADDER: Dict[str, Dict[str, List[str]]] = {
    "directories": {
        "small": ["raft-small-directories.txt", "directory-list-2.3-small.txt",
                  "httparchive_directories_1m_*.txt"],
        "medium": ["raft-medium-directories.txt", "directory-list-2.3-medium.txt",
                   "httparchive_directories_1m.txt"],
        "large": ["raft-large-directories.txt", "directory-list-2.3-big.txt"],
    },
    "files": {
        "small": ["raft-small-files.txt", "httparchive_files_1m_*.txt"],
        "medium": ["raft-medium-files.txt"],
        "large": ["raft-large-files.txt"],
    },
}


def generic_list(purpose: str, tier: str, assetnote_base: str = "") -> str:
    """Best installed generic list for a purpose at a tier."""
    for cand in _LADDER.get(purpose, {}).get(tier, []):
        hit = resolve_list(cand, assetnote_base)
        if hit:
            return hit
    return ""


def ladder(purpose: str, start_tier: str = "small", assetnote_base: str = "") -> List[str]:
    """Ordered, de-duplicated ladder of installed generic lists from start_tier."""
    order = ["small", "medium", "large"]
    if start_tier in order:
        order = order[order.index(start_tier):]
    out, seen = [], set()
    for tier in order:
        hit = generic_list(purpose, tier, assetnote_base)
        if hit and hit not in seen:
            seen.add(hit)
            out.append(hit)
    return out


def coagula_catalog(assetnote_base: str = "") -> dict:
    """Summary catalog of installed lists per source with a tier histogram."""
    cat: dict = {"sources": {}, "ladder_resolved": {}}
    sources = []
    wc = _seclists_web_content()
    if wc is not None:
        sources.append(("seclists", wc))
    ab = find_assetnote_base(assetnote_base)
    if ab:
        sources.append(("assetnote", Path(ab)))
    for name, root in sources:
        small = med = large = 0
        total = 0
        try:
            for p in root.rglob("*.txt"):
                if not p.is_file():
                    continue
                total += 1
                sz = _safe_size(p)
                if sz < TIER_SMALL:
                    small += 1
                elif sz < TIER_MEDIUM:
                    med += 1
                else:
                    large += 1
        except OSError:
            pass
        cat["sources"][name] = {"root": str(root), "lists": total,
                                "small": small, "medium": med, "large": large}
    for purpose in ("directories", "files"):
        cat["ladder_resolved"][purpose] = ladder(purpose, "small", assetnote_base)
    return cat


def ignite(argv=None):
    import argparse
    ap = argparse.ArgumentParser(
        description="Show the consolidated SecLists + Assetnote wordlist catalog.")
    ap.add_argument("--assetnote-base", default="", help="Assetnote wordlists root.")
    args = ap.parse_args(argv)
    print(json.dumps(coagula_catalog(args.assetnote_base), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(ignite())
