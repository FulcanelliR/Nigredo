"""Reverse-DNS candidate generation (opt-in)."""

from __future__ import annotations

import ipaddress
import socket
from typing import Callable, Iterable, Optional

# a lookup: IP string -> host names
PtrLookup = Callable[[str], list[str]]

# max IPs to expand a range into
DEFAULT_MAX_HOSTS = 1024


def _clean_name(name: Optional[str]) -> Optional[str]:
    if not name:
        return None
    name = name.strip().rstrip(".").lower()
    return name or None


def stdlib_ptr(ip: str) -> list[str]:
    """Default PTR lookup via socket.gethostbyaddr."""

    try:
        primary, aliases, _addrs = socket.gethostbyaddr(ip)
    except (socket.herror, socket.gaierror, OSError):
        return []
    names: list[str] = []
    for raw in [primary, *aliases]:
        cleaned = _clean_name(raw)
        if cleaned and cleaned not in names:
            names.append(cleaned)
    return names


def dnspython_ptr(ip: str) -> list[str]:
    """PTR lookup via the optional dnspython package."""

    import dns.resolver  # type: ignore
    import dns.reversename  # type: ignore

    rev = dns.reversename.from_address(ip)
    names: list[str] = []
    try:
        answer = dns.resolver.resolve(rev, "PTR")
    except Exception:  # noqa: BLE001
        return []
    for record in answer:
        cleaned = _clean_name(str(record))
        if cleaned and cleaned not in names:
            names.append(cleaned)
    return names


def expand_targets(
    ips: Iterable[str],
    cidrs: Iterable[str] = (),
    *,
    max_hosts: int = DEFAULT_MAX_HOSTS,
) -> list[str]:
    """Expand explicit IPs plus any CIDRs/ranges into a deduped IP list."""

    out: list[str] = []
    seen: set[str] = set()

    def add(addr: str) -> None:
        if addr not in seen:
            seen.add(addr)
            out.append(addr)

    for ip in ips:
        ip = ip.strip()
        if ip:
            add(ip)

    for cidr in cidrs:
        cidr = cidr.strip()
        if not cidr:
            continue
        net = ipaddress.ip_network(cidr, strict=False)
        hosts = net.hosts() if net.num_addresses > 2 else net
        for addr in hosts:
            if len(out) >= max_hosts:
                raise ValueError(
                    f"rDNS target expansion exceeds max_hosts={max_hosts}; "
                    f"narrow the range or raise the cap"
                )
            add(str(addr))

    return out


def gather_rdns_candidates(
    ips: Iterable[str],
    cidrs: Iterable[str] = (),
    *,
    lookup: Optional[PtrLookup] = None,
    max_hosts: int = DEFAULT_MAX_HOSTS,
) -> list[str]:
    """Collect candidate host names from reverse DNS of the given IPs/CIDRs."""

    resolve = lookup or stdlib_ptr
    addrs = expand_targets(ips, cidrs, max_hosts=max_hosts)
    names: list[str] = []
    seen: set[str] = set()
    for addr in addrs:
        for name in resolve(addr):
            cleaned = _clean_name(name)
            if cleaned and cleaned not in seen:
                seen.add(cleaned)
                names.append(cleaned)
    return names


def merge_candidates(wordlist: Iterable[str], extra: Iterable[str]) -> list[str]:
    """Merge a wordlist with extra candidates, deduped, order preserved."""

    out: list[str] = []
    seen: set[str] = set()
    for source in (wordlist, extra):
        for item in source:
            item = item.strip()
            if item and item not in seen:
                seen.add(item)
                out.append(item)
    return out
