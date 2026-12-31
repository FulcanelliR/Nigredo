"""Virtual-host discovery by Host-header and TLS-SNI fuzzing."""

from .http_probe import ProbeResult, RawResponse, SocketTransport, Transport, probe
from .compare import Decision, decide, normalize_body, similarity, extract_title
from .scanner import (
    Target,
    Baseline,
    VhostFinding,
    RateLimiter,
    random_host,
    establish_baseline,
    scan_target,
    scan,
)

__all__ = [
    "ProbeResult",
    "RawResponse",
    "SocketTransport",
    "Transport",
    "probe",
    "Decision",
    "decide",
    "normalize_body",
    "similarity",
    "extract_title",
    "Target",
    "Baseline",
    "VhostFinding",
    "RateLimiter",
    "random_host",
    "establish_baseline",
    "scan_target",
    "scan",
]

__version__ = "0.1.0"
