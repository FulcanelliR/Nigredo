"""Command-line interface."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Optional, TextIO

from . import rdns
from .scanner import Target, VhostFinding, scan_target


def solve_ports(spec: str) -> list[int]:
    ports: list[int] = []
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        ports.append(int(chunk))
    return ports


def coagula_targets(ips: list[str], schemes: list[str], ports: Optional[list[int]]) -> list[Target]:
    default_port = {"http": 80, "https": 443}
    targets: list[Target] = []
    for ip in ips:
        for scheme in schemes:
            use_ports = ports if ports else [default_port[scheme]]
            for port in use_ports:
                targets.append(Target(ip=ip, scheme=scheme, port=port))
    return targets


def imbibe_lines(path: str) -> list[str]:
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return [line.rstrip("\n") for line in handle]


def coagula_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vhostfinder",
        description="Discover virtual hosts by Host-header and TLS-SNI fuzzing (authorized use only).",
    )
    parser.add_argument("-t", "--target", action="append", default=[], metavar="IP",
                        help="Target IP or host endpoint to connect to (repeatable).")
    parser.add_argument("--target-file", metavar="PATH",
                        help="File of target endpoints, one per line.")
    parser.add_argument("-w", "--wordlist", required=True, metavar="PATH",
                        help="Wordlist of candidate virtual host names, one per line.")
    parser.add_argument("--ports", metavar="LIST",
                        help="Comma-separated ports. Default: 80 for http, 443 for https.")
    parser.add_argument("--scheme", choices=["http", "https", "both"], default="https",
                        help="Scheme to probe. Default: https.")
    parser.add_argument("--threshold", type=float, default=0.9, metavar="FLOAT",
                        help="Body similarity floor 0..1. Below this versus baseline = vhost. Default: 0.9.")
    parser.add_argument("-c", "--concurrency", type=int, default=10, metavar="N",
                        help="Concurrent requests per target. Default: 10.")
    parser.add_argument("--rps", type=float, default=0.0, metavar="FLOAT",
                        help="Global max requests per second (0 = unlimited). Default: 0.")
    parser.add_argument("--timeout", type=float, default=10.0, metavar="SECONDS",
                        help="Per-request timeout. Default: 10.")
    parser.add_argument("--follow-redirects", action="store_true",
                        help="Follow same-endpoint relative redirects. Default: off.")
    parser.add_argument("--sni-mismatch", action="store_true",
                        help="Send a random SNI while Host carries the candidate (test Host-based routing).")
    parser.add_argument("--verify-tls", action="store_true",
                        help="Verify TLS certificates. Default: off (recon against IPs with arbitrary SNI).")
    parser.add_argument("--http2", action="store_true",
                        help="Prefer HTTP/2 via ALPN with automatic HTTP/1.1 fallback (https only). "
                             "Requires the optional 'h2' package only when h2 is negotiated.")
    parser.add_argument("--rdns", action="store_true",
                        help="Add reverse-DNS (PTR) names of the target IPs to the candidate list.")
    parser.add_argument("--rdns-cidr", action="append", default=[], metavar="CIDR",
                        help="Also take PTR names from every IP in this CIDR/range (repeatable). Implies --rdns.")
    parser.add_argument("-o", "--output", metavar="PATH",
                        help="Write JSONL findings here instead of stdout.")
    return parser


def ignite(argv: Optional[list[str]] = None) -> int:
    parser = coagula_arg_parser()
    args = parser.parse_args(argv)

    ips: list[str] = list(args.target)
    if args.target_file:
        ips.extend(x for x in imbibe_lines(args.target_file) if x.strip())
    ips = [x.strip() for x in ips if x.strip()]
    if not ips:
        parser.error("no targets given (use --target or --target-file)")

    try:
        hosts = [h for h in imbibe_lines(args.wordlist) if h.strip()]
    except OSError as exc:
        parser.error(f"cannot read wordlist: {exc}")
    if not hosts:
        parser.error("wordlist is empty")

    schemes = ["http", "https"] if args.scheme == "both" else [args.scheme]
    ports = solve_ports(args.ports) if args.ports else None
    targets = coagula_targets(ips, schemes, ports)

    # optional reverse-DNS candidate sourcing
    if args.rdns or args.rdns_cidr:
        try:
            rdns_names = rdns.gather_rdns_candidates(ips, args.rdns_cidr)
        except ValueError as exc:
            parser.error(str(exc))
        if rdns_names:
            before = len(hosts)
            hosts = rdns.merge_candidates(hosts, rdns_names)
            print(
                f"[*] rDNS added {len(hosts) - before} new candidate(s) "
                f"from {len(rdns_names)} PTR name(s)",
                file=sys.stderr,
            )
        else:
            print("[*] rDNS found no PTR names for the given targets", file=sys.stderr)

    out: TextIO = sys.stdout
    out_handle = None
    if args.output:
        out_handle = open(args.output, "w", encoding="utf-8")
        out = out_handle

    total = 0

    def emit(finding: VhostFinding) -> None:
        nonlocal total
        total += 1
        out.write(json.dumps(finding.to_json_obj()) + "\n")
        out.flush()

    def status(msg: str) -> None:
        print(f"[*] {msg}", file=sys.stderr)

    try:
        for target in targets:
            status(f"scanning {target.scheme}://{target.ip}:{target.port} with {len(hosts)} candidates")
            scan_target(
                target, hosts,
                timeout=args.timeout,
                follow_redirects=args.follow_redirects,
                verify_tls=args.verify_tls,
                http2=args.http2,
                threshold=args.threshold,
                concurrency=args.concurrency,
                rps=args.rps,
                sni_mismatch=args.sni_mismatch,
                on_finding=emit,
                on_status=status,
            )
    finally:
        if out_handle:
            out_handle.close()

    print(f"[+] done: {total} vhost(s) across {len(targets)} target endpoint(s)", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(ignite())
