"""Orchestration: baselines, catch-all handling, concurrency, rate limiting."""

from __future__ import annotations

import secrets
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Callable, Iterable, Optional

from .compare import Decision, decide, normalize_body, similarity
from .http_probe import ProbeResult, SocketTransport, Transport, probe


@dataclass(frozen=True)
class Target:
    """A connection endpoint and the scheme/port to probe it on."""

    ip: str
    scheme: str
    port: int


@dataclass
class Baseline:
    """Baseline captured from random, nonexistent Host values."""

    target: Target
    primary: ProbeResult
    # second random probe, to measure default-response variance
    secondary: Optional[ProbeResult] = None
    self_similarity: float = 1.0
    effective_threshold: float = 0.9
    usable: bool = True
    note: str = ""


@dataclass
class VhostFinding:
    ip: str
    host: str
    scheme: str
    port: int
    status: Optional[int]
    content_length: int
    similarity: float
    reason: str
    # ALPN-negotiated protocol of the candidate probe
    negotiated_protocol: Optional[str] = None

    def to_json_obj(self) -> dict:
        return {
            "ip": self.ip,
            "host": self.host,
            "scheme": self.scheme,
            "port": self.port,
            "status": self.status,
            "content_length": self.content_length,
            "similarity": round(self.similarity, 4),
            "reason": self.reason,
            "negotiated_protocol": self.negotiated_protocol,
        }


class RateLimiter:
    """Global rate limiter: at most one dispatch per min_interval."""

    def __init__(self, rps: float):
        self.min_interval = 1.0 / rps if rps and rps > 0 else 0.0
        self._lock = threading.Lock()
        self._next_at = 0.0

    def wait(self) -> None:
        if self.min_interval <= 0:
            return
        with self._lock:
            now = time.monotonic()
            if now < self._next_at:
                sleep_for = self._next_at - now
            else:
                sleep_for = 0.0
                self._next_at = now
            self._next_at += self.min_interval
        if sleep_for > 0:
            time.sleep(sleep_for)


def random_host(suffix: str = ".invalid") -> str:
    """Generate a random, almost-certainly nonexistent Host value."""

    label = secrets.token_hex(12)
    return f"{label}{suffix}"


def establish_baseline(
    target: Target,
    *,
    transport: Transport,
    timeout: float = 10.0,
    follow_redirects: bool = False,
    verify_tls: bool = False,
    http2: bool = False,
    threshold: float = 0.9,
    rate: Optional[RateLimiter] = None,
    host_factory: Callable[[], str] = random_host,
) -> Baseline:
    """Probe two random hosts to capture the catch-all/default response."""

    if rate:
        rate.wait()
    primary = probe(
        transport, target.ip, host_factory(), target.scheme, target.port,
        timeout=timeout, follow_redirects=follow_redirects, verify_tls=verify_tls,
        http2=http2,
    )
    if not primary.ok:
        return Baseline(
            target=target, primary=primary, usable=False,
            effective_threshold=threshold,
            note=f"baseline probe failed: {primary.error}",
        )

    if rate:
        rate.wait()
    secondary = probe(
        transport, target.ip, host_factory(), target.scheme, target.port,
        timeout=timeout, follow_redirects=follow_redirects, verify_tls=verify_tls,
        http2=http2,
    )

    self_sim = 1.0
    eff = threshold
    note = ""
    if secondary.ok:
        a = normalize_body(primary.body_text, primary.host, secondary.host)
        b = normalize_body(secondary.body_text, secondary.host, primary.host)
        self_sim = similarity(a, b)
        if self_sim < threshold:
            # default page varies; lower the threshold
            eff = max(0.0, min(threshold, self_sim - 0.05))
            note = (
                f"dynamic baseline: random hosts self-similarity {self_sim:.3f}; "
                f"threshold lowered to {eff:.3f}"
            )
    else:
        note = f"secondary baseline probe failed: {secondary.error}"

    return Baseline(
        target=target,
        primary=primary,
        secondary=secondary if secondary.ok else None,
        self_similarity=self_sim,
        effective_threshold=eff,
        usable=True,
        note=note,
    )


def scan_target(
    target: Target,
    hosts: Iterable[str],
    *,
    transport: Optional[Transport] = None,
    timeout: float = 10.0,
    follow_redirects: bool = False,
    verify_tls: bool = False,
    http2: bool = False,
    threshold: float = 0.9,
    concurrency: int = 10,
    rps: float = 0.0,
    sni_mismatch: bool = False,
    host_factory: Callable[[], str] = random_host,
    on_finding: Optional[Callable[[VhostFinding], None]] = None,
    on_status: Optional[Callable[[str], None]] = None,
) -> list[VhostFinding]:
    """Scan one target against a list of candidate hosts; return the findings."""

    transport = transport or SocketTransport()
    rate = RateLimiter(rps)
    hosts = list(dict.fromkeys(h.strip() for h in hosts if h.strip()))

    baseline = establish_baseline(
        target, transport=transport, timeout=timeout,
        follow_redirects=follow_redirects, verify_tls=verify_tls, http2=http2,
        threshold=threshold, rate=rate, host_factory=host_factory,
    )
    if on_status:
        who = f"{target.scheme}://{target.ip}:{target.port}"
        if not baseline.usable:
            on_status(f"{who} baseline unusable: {baseline.note}")
        else:
            msg = f"{who} baseline status={baseline.primary.status} len={baseline.primary.content_length}"
            if baseline.note:
                msg += f" ({baseline.note})"
            on_status(msg)

    if not baseline.usable:
        return []

    eff_threshold = baseline.effective_threshold
    findings: list[VhostFinding] = []
    findings_lock = threading.Lock()

    def work(host: str) -> Optional[VhostFinding]:
        rate.wait()
        sni = None
        if sni_mismatch and target.scheme == "https":
            # send a nonexistent SNI while Host carries the candidate
            sni = host_factory()
        cand = probe(
            transport, target.ip, host, target.scheme, target.port,
            timeout=timeout, follow_redirects=follow_redirects,
            verify_tls=verify_tls, sni=sni, http2=http2,
        )
        decision: Decision = decide(baseline.primary, cand, eff_threshold)
        if not decision.is_vhost:
            return None
        return VhostFinding(
            ip=target.ip,
            host=host,
            scheme=target.scheme,
            port=target.port,
            status=cand.status,
            content_length=cand.content_length,
            similarity=decision.similarity,
            reason=decision.reason,
            negotiated_protocol=cand.negotiated_protocol,
        )

    workers = max(1, concurrency)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(work, h): h for h in hosts}
        for fut in as_completed(futures):
            finding = fut.result()
            if finding is None:
                continue
            with findings_lock:
                findings.append(finding)
            if on_finding:
                on_finding(finding)

    findings.sort(key=lambda f: f.host)
    return findings


def scan(
    targets: Iterable[Target],
    hosts: Iterable[str],
    **kwargs,
) -> list[VhostFinding]:
    """Scan several targets. kwargs are passed through to scan_target."""

    hosts = list(hosts)
    all_findings: list[VhostFinding] = []
    for target in targets:
        all_findings.extend(scan_target(target, hosts, **kwargs))
    return all_findings
