"""FQDN<->IP confirmed-scope resolver."""
from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from pathlib import Path

@dataclass
class PairVote:
    """One (ip, fqdn) candidate and which sources confirmed it."""
    ip: str
    fqdn: str
    sources: list[str] = field(default_factory=list)

    @property
    def votes(self) -> int:
        return len(set(self.sources))

    @property
    def confirmed(self) -> bool:
        s = set(self.sources)
        return "dnsx" in s or len(s) >= 2

    @property
    def is_cloud_generic(self) -> bool:
        """True for cloud-provider backend PTR names."""
        f = self.fqdn.lower()
        markers = ("compute.amazonaws.com", "amazonaws.com", "cloudapp.azure.com",
                   "cloudapp.net", "azure.com", "bc.googleusercontent.com",
                   "googleusercontent.com", "compute.internal", "ec2.internal")
        return any(m in f for m in markers)

@dataclass
class ResolveResult:
    confirmed_1to1: list[PairVote] = field(default_factory=list)
    confirmed_multi: list[PairVote] = field(default_factory=list)
    unconfirmed: list[PairVote] = field(default_factory=list)

    def part1_fqdns(self) -> list[str]:
        """FQDNs that earn FULL active scanning (1:1 confirmed only)."""
        return sorted({p.fqdn for p in self.confirmed_1to1})

    def part2_fqdns(self) -> list[str]:
        """FQDNs for client-side harvest (1:1 + multi, all confirmed)."""
        return sorted({p.fqdn for p in self.confirmed_1to1 + self.confirmed_multi})

def _norm_fqdn(s: str) -> str:
    return (s or "").strip().lower().rstrip(".")

def _norm_ip(s: str) -> str:
    return (s or "").strip()

def gather_dnsx_pairs(outdir: Path) -> dict[tuple[str, str], set[str]]:
    """Gather FQDN-to-IP pairs from subdomains_*.clean.csv."""
    import csv
    pairs: dict[tuple[str, str], set[str]] = {}
    for csvf in sorted(Path(outdir).glob("subdomains_*.clean.csv")):
        try:
            with open(csvf, newline="") as f:
                reader = csv.DictReader(f)
                for row in reader:
                    if (row.get("type") or "").strip().upper() != "A":
                        continue
                    fqdn = _norm_fqdn(row.get("subdomain", ""))
                    ip = _norm_ip(row.get("value", ""))
                    if fqdn and ip:
                        pairs.setdefault((ip, fqdn), set()).add("dnsx")
        except (OSError, csv.Error):
            continue
    return pairs

def gather_nessus_pairs(nessus_hosts: dict) -> dict[tuple[str, str], set[str]]:
    """Gather IP<->FQDN pairs from a parsed nessus hosts dict."""
    pairs: dict[tuple[str, str], set[str]] = {}
    for ip, host in (nessus_hosts or {}).items():
        ip = _norm_ip(ip)
        for fqdn in host.get("hostnames", []) or []:
            fqdn = _norm_fqdn(fqdn)
            if fqdn and ip:
                pairs.setdefault((ip, fqdn), set()).add("nessus")
    return pairs

def gather_dig_pairs(candidate_fqdns, candidate_ips, dig_forward, dig_reverse
                     ) -> dict[tuple[str, str], set[str]]:
    """Confirm candidate pairs with dig in both directions."""
    pairs: dict[tuple[str, str], set[str]] = {}
    for fqdn in candidate_fqdns:
        fqdn = _norm_fqdn(fqdn)
        try:
            for ip in dig_forward(fqdn) or []:
                pairs.setdefault((_norm_ip(ip), fqdn), set()).add("dig")
        except Exception:  # noqa: BLE001
            continue
    cand_fqdn_set = {_norm_fqdn(f) for f in candidate_fqdns}
    for ip in candidate_ips:
        ip = _norm_ip(ip)
        try:
            for fqdn in dig_reverse(ip) or []:
                fqdn = _norm_fqdn(fqdn)
                if fqdn in cand_fqdn_set:
                    pairs.setdefault((ip, fqdn), set()).add("dig")
        except Exception:  # noqa: BLE001
            continue
    return pairs

def _merge(*pair_maps) -> dict[tuple[str, str], set[str]]:
    merged: dict[tuple[str, str], set[str]] = {}
    for pm in pair_maps:
        for key, srcs in pm.items():
            merged.setdefault(key, set()).update(srcs)
    return merged

def resolve_pairs(dnsx_pairs, nessus_pairs, dig_forward, dig_reverse
                  ) -> ResolveResult:
    """Combine sources, apply dig confirmation, then the 2-of-3 rule and tiering."""
    base = _merge(dnsx_pairs, nessus_pairs)
    cand_fqdns = {f for (_ip, f) in base}
    cand_ips = {ip for (ip, _f) in base}

    dig_pairs = gather_dig_pairs(cand_fqdns, cand_ips, dig_forward, dig_reverse)

    allp = _merge(base, dig_pairs)
    votes = [PairVote(ip=ip, fqdn=fqdn, sources=sorted(srcs))
             for (ip, fqdn), srcs in allp.items()]

    confirmed = [v for v in votes if v.confirmed]
    unconfirmed = [v for v in votes if not v.confirmed]

    by_ip: dict[str, list[PairVote]] = {}
    by_fqdn: dict[str, list[PairVote]] = {}
    for v in confirmed:
        by_ip.setdefault(v.ip, []).append(v)
        by_fqdn.setdefault(v.fqdn, []).append(v)

    one_to_one, multi = [], []
    for v in confirmed:
        if len(by_ip[v.ip]) == 1 and len(by_fqdn[v.fqdn]) == 1:
            one_to_one.append(v)
        else:
            multi.append(v)

    return ResolveResult(confirmed_1to1=sorted(one_to_one, key=lambda p: (p.ip, p.fqdn)),
                         confirmed_multi=sorted(multi, key=lambda p: (p.ip, p.fqdn)),
                         unconfirmed=sorted(unconfirmed, key=lambda p: (p.ip, p.fqdn)))

def fix_pairs_json(result: ResolveResult, outdir: Path) -> Path:
    """Persist the full derivation for the report tab + audit trail."""
    out = Path(outdir) / "fqdn_pairs.json"
    payload = {
        "confirmed_1to1": [asdict(p) for p in result.confirmed_1to1],
        "confirmed_multi": [asdict(p) for p in result.confirmed_multi],
        "unconfirmed": [asdict(p) for p in result.unconfirmed],
        "summary": {
            "part1_fqdns": result.part1_fqdns(),
            "part2_fqdns": result.part2_fqdns(),
        },
    }
    out.write_text(json.dumps(payload, indent=2))
    return out
