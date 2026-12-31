"""Scope allowlist guard for targets."""
from __future__ import annotations

import ipaddress
from pathlib import Path

class ScopeViolation(Exception):
    """Raised when a target is not in the allowlist."""

class ScopeGuard:
    def __init__(self) -> None:
        self._networks: list[ipaddress._BaseNetwork] = []
        self._exact_hosts: set[str] = set()
        self._wildcards: list[str] = []

    @classmethod
    def from_file(cls, path: str | Path) -> "ScopeGuard":
        guard = cls()
        for raw in Path(path).read_text().splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            guard.add_rule(line)
        if not guard._networks and not guard._exact_hosts and not guard._wildcards:
            raise ValueError(f"Scope file {path} contained no usable rules")
        return guard

    def add_rule(self, rule: str) -> None:
        rule = rule.strip().lower()
        if rule.startswith("*."):
            self._wildcards.append(rule[1:])
            return
        try:
            net = ipaddress.ip_network(rule, strict=False)
            self._networks.append(net)
            return
        except ValueError:
            pass
        self._exact_hosts.add(rule)

    def exact_hostnames(self) -> list[str]:
        """Return the exact (non-wildcard) in-scope hostnames."""
        return sorted(self._exact_hosts)

    def _is_ip_in_scope(self, ip: ipaddress._BaseAddress) -> bool:
        return any(ip in net for net in self._networks)

    def has_ip_rules(self) -> bool:
        """True if the scope defines any IP/CIDR rule."""
        return bool(self._networks)

    def ip_in_scope(self, ip: str) -> bool:
        """True if an IP string falls inside an authorized IP/CIDR rule."""
        try:
            return self._is_ip_in_scope(ipaddress.ip_address(ip.strip()))
        except ValueError:
            return False

    def _is_host_in_scope(self, host: str) -> bool:
        if host in self._exact_hosts:
            return True
        return any(host.endswith(suffix) for suffix in self._wildcards)

    def check(self, target: str) -> None:
        """Raise ScopeViolation if target is not authorized."""
        t = target.strip().lower()

        if "/" in t:
            try:
                net = ipaddress.ip_network(t, strict=False)
                if any(net.subnet_of(a) for a in self._networks
                       if a.version == net.version):
                    return
                raise ScopeViolation(
                    f"Network {target} is not within any authorized CIDR/range")
            except ValueError:
                pass

        try:
            ip = ipaddress.ip_address(t)
            if self._is_ip_in_scope(ip):
                return
            raise ScopeViolation(f"IP {target} is not within any authorized CIDR/range")
        except ValueError:
            if self._is_host_in_scope(t):
                return
            raise ScopeViolation(f"Hostname {target} is not in the authorized allowlist")

    def filter_targets(self, targets: list[str]) -> list[str]:
        """Validate all targets, raising on the first violation."""
        for t in targets:
            self.check(t)
        return targets

    def scannable_targets(self, max_hosts: int = 4096) -> list[str]:
        """Expand the scope rules into concrete scannable targets."""
        targets: list[str] = []

        targets.extend(sorted(self._exact_hosts))

        total = 0
        for net in self._networks:
            n = net.num_addresses
            if n == 1:
                targets.append(str(net.network_address))
                total += 1
                continue
            usable = n - 2 if n > 2 else n
            if total + usable > max_hosts:
                raise ValueError(
                    f"scope.txt expands to more than {max_hosts} hosts; "
                    f"list specific hosts in targets.txt instead of relying on "
                    f"the scope fallback for a range this large")
            hosts = list(net.hosts()) or [net.network_address]
            total += len(hosts)
            targets.extend(str(h) for h in hosts)

        seen: set[str] = set()
        uniq: list[str] = []
        for t in targets:
            if t not in seen:
                seen.add(t)
                uniq.append(t)
        return uniq
