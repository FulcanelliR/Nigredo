"""Response comparison and the vhost decision."""

from __future__ import annotations

import difflib
import hashlib
import re
from dataclasses import dataclass
from typing import Optional

from .http_probe import ProbeResult

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_WS_RE = re.compile(r"\s+")
# cap body length fed to the matcher
_RATIO_MAX_CHARS = 20_000


def extract_title(body_text: str) -> Optional[str]:
    match = _TITLE_RE.search(body_text)
    if not match:
        return None
    return _WS_RE.sub(" ", match.group(1)).strip() or None


def normalize_body(body_text: str, *hosts: str) -> str:
    """Normalize a body for comparison."""

    text = body_text
    for host in hosts:
        if host:
            text = text.replace(host, "")
    text = _WS_RE.sub(" ", text).strip().lower()
    return text


def purify_location(location: str, *hosts: str) -> str:
    """Normalize a redirect target for comparison."""
    if not location:
        return ""
    text = location
    for host in hosts:
        if host:
            text = text.replace(host, "")
    return _WS_RE.sub(" ", text).strip().lower()


def body_hash(normalized: str) -> str:
    return hashlib.sha256(normalized.encode("utf-8", errors="replace")).hexdigest()


def similarity(a_norm: str, b_norm: str) -> float:
    """Return a 0..1 similarity ratio between two normalized bodies."""

    if a_norm == b_norm:
        return 1.0
    a = a_norm[:_RATIO_MAX_CHARS]
    b = b_norm[:_RATIO_MAX_CHARS]
    if not a and not b:
        return 1.0
    return difflib.SequenceMatcher(None, a, b, autojunk=True).ratio()


@dataclass
class Decision:
    is_vhost: bool
    similarity: float
    reason: str


def decide(
    baseline: ProbeResult,
    candidate: ProbeResult,
    threshold: float = 0.9,
) -> Decision:
    """Decide whether candidate is a distinct virtual host versus baseline."""

    # a failed probe is not a finding
    if not candidate.ok:
        return Decision(False, 0.0, f"probe failed: {candidate.error}")
    if not baseline.ok:
        return Decision(False, 0.0, "baseline probe failed, cannot compare")

    base_norm = normalize_body(baseline.body_text, baseline.host, candidate.host)
    cand_norm = normalize_body(candidate.body_text, candidate.host, baseline.host)
    ratio = similarity(base_norm, cand_norm)

    # strong signals
    strong: list[str] = []
    if candidate.status != baseline.status:
        strong.append(f"status {candidate.status} != baseline {baseline.status}")
    # redirect target differs from baseline (after stripping echoed Host)
    base_loc = purify_location(baseline.location or "", baseline.host, candidate.host)
    cand_loc = purify_location(candidate.location or "", candidate.host, baseline.host)
    if cand_loc != base_loc:
        strong.append(
            f"location {candidate.location!r} != baseline {baseline.location!r}"
        )
    if ratio < threshold:
        strong.append(f"body similarity {ratio:.3f} < {threshold:.3f}")

    # supporting signal: title difference
    title_differs = (candidate.title or None) != (baseline.title or None)

    is_vhost = bool(strong)
    if is_vhost:
        if title_differs:
            strong.append(f"title {candidate.title!r} != baseline {baseline.title!r}")
        reason = "; ".join(strong)
    else:
        reason = f"matches baseline (similarity {ratio:.3f})"
    return Decision(is_vhost, ratio, reason)
