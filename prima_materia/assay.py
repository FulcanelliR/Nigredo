#!/usr/bin/env python3
"""Correlate a scope IP list with subfinder output and turn in-scope FQDNs into URLs."""
import argparse
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
from collections import defaultdict, namedtuple
from concurrent.futures import ThreadPoolExecutor
__version__ = "0.2.0"
"""DNS layer: reverse lookups, forward A-record resolution, CNAME chasing."""
import threading
DIG_TIMEOUT = 5
MAX_CNAME_DEPTH = 10
BRACKET = re.compile(r"\[([^\]]+)\]")
DNS_MIN_INTERVAL = 0.15
_dns_gate_lock = threading.Lock()
_dns_last_call = [0.0]
def _dns_pace():
    """Block until at least DNS_MIN_INTERVAL has passed since the last dig start."""
    with _dns_gate_lock:
        now = time.monotonic()
        wait = DNS_MIN_INTERVAL - (now - _dns_last_call[0])
        if wait > 0:
            time.sleep(wait)
        _dns_last_call[0] = time.monotonic()
def run(cmd, retries=2, backoff=0.5):
    """Run a command, retrying on timeout. Returns (stdout, ok)."""
    for attempt in range(retries + 1):
        try:
            _dns_pace()
            r = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=DIG_TIMEOUT)
            if r.returncode == 0:
                return r.stdout, True
        except subprocess.TimeoutExpired:
            pass
        except (FileNotFoundError, OSError):
            return "", False
        if attempt < retries:
            time.sleep(backoff * (2 ** attempt))
    return "", False
def is_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False
def norm(name):
    return name.strip().rstrip(".").lower()
def has_no_ptr(ip):
    """True only if the resolver positively says the PTR record is absent."""
    out, ok = run(["dig", "+noall", "+comments", "-x", ip])
    if not ok:
        return None
    if "status: NXDOMAIN" in out:
        return True
    if "status: NOERROR" in out:
        m = re.search(r"ANSWER:\s*(\d+)", out)
        if m and int(m.group(1)) == 0:
            return True
        return None
    return None
def ptr_lookup(ip):
    """Return (ip, names, confident); confident=False means the lookup was unreliable."""
    names, seen = [], set()
    dig_out, dig_ok = run(["dig", "+short", "-x", ip])
    for line in dig_out.splitlines():
        n = norm(line)
        if n and n not in seen:
            seen.add(n); names.append(n)
    host_out, host_ok = run(["host", ip])
    for line in host_out.splitlines():
        if "domain name pointer" in line:
            n = norm(line.rsplit("domain name pointer", 1)[1])
            if n and n not in seen:
                seen.add(n); names.append(n)
    if names:
        return ip, names, True
    return ip, [], bool(has_no_ptr(ip)) and (dig_ok or host_ok)
def a_lookup_status(name):
    """Return (ips, ok); ok=False means the lookup itself failed."""
    out, ok = run(["dig", "+short", name])
    ips = [l.strip() for l in out.splitlines() if is_ip(l.strip())]
    return ips, ok
def a_lookup(name):
    ips, _ = a_lookup_status(name)
    return ips
def resolve_chain(name, idx, do_dig, cache, depth=0, seen=None):
    """Follow CNAMEs (in-file first, dig as fallback) to (ips, ok).
    ok=False means a lookup in the chain failed (timeout/error), so an empty
    result is UNKNOWN, not a confirmed absence - the caller must not read it as
    'unresolved' (the unknown-vs-absent distinction the rest of the DNS layer keeps)."""
    if name in cache:
        return cache[name]
    seen = seen or set()
    if depth > MAX_CNAME_DEPTH or name in seen:
        return set(), True
    seen.add(name)
    ips, ok = set(), True
    for t in idx.get(name, []):
        if is_ip(t):
            ips.add(t)
        else:
            sub_ips, sub_ok = resolve_chain(t, idx, do_dig, cache, depth + 1, seen)
            ips |= sub_ips
            ok = ok and sub_ok
    if not ips and do_dig:
        looked, lok = a_lookup_status(name)
        ips, ok = set(looked), ok and lok
    cache[name] = (ips, ok)
    return ips, ok
def name_resolves(name, do_dig):
    """True if a forward lookup of this FQDN returns at least one A record."""
    return bool(a_lookup(name)) if do_dig else True
"""Correlation: join subfinder names to the in-scope IP list."""
def solve_subs(path):
    """Parse a subdomains file into (name, targets) records."""
    records = []
    if not path or not os.path.isfile(path):
        print(f"[host_validation] subdomains file not found ({path}); "
              f"proceeding with IP-only correlation.", file=sys.stderr)
        return records
    try:
        fh = open(path, errors="replace")
    except OSError as e:
        print(f"[host_validation] cannot read subdomains file ({path}): {e}; "
              f"proceeding with IP-only correlation.", file=sys.stderr)
        return records
    with fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            fields = BRACKET.findall(line)
            if fields:
                name = norm(line.split("[", 1)[0])
                targets = [norm(t) for t in (fields if is_ip(fields[0].strip())
                                             else fields[1:])]
            elif "," in line:
                parts = [p.strip() for p in line.split(",")]
                name, targets = norm(parts[0]), [norm(p) for p in parts[1:]]
            else:
                name, targets = norm(line.split()[0]), []
            if name:
                records.append((name, [t for t in targets if t]))
    return records
MAX_CIDR_HOSTS = 65536

def imbibe_ips(path):
    """Read targets.txt into a flat list of IPs, returning (ips, expanded_from_cidr)."""
    ips, seen = [], set()
    expanded_from_cidr = False
    with open(path, errors="replace") as fh:
        for lineno, raw in enumerate(fh, 1):
            entry = raw.strip()
            if not entry or entry.startswith("#"):
                continue
            if "/" in entry:
                try:
                    net = ipaddress.ip_network(entry, strict=False)
                except ValueError:
                    sys.exit(f"targets.txt line {lineno}: '{entry}' is not a valid "
                             f"IP or CIDR block.")
                count = net.num_addresses
                if count > MAX_CIDR_HOSTS:
                    sys.exit(f"targets.txt line {lineno}: {entry} expands to {count} "
                             f"addresses, over the {MAX_CIDR_HOSTS} cap. Narrow the "
                             f"block (or raise MAX_CIDR_HOSTS if you truly mean it).")
                expanded_from_cidr = True
                members = list(net.hosts()) or [net.network_address]
                for addr in members:
                    s = str(addr)
                    if s not in seen:
                        seen.add(s); ips.append(s)
            else:
                if entry not in seen:
                    seen.add(entry); ips.append(entry)
    return ips, expanded_from_cidr

def _canon_ip(s: str) -> str:
    """Canonical IP string for scope comparison; original string if unparseable."""
    import ipaddress
    try:
        return str(ipaddress.ip_address(str(s).strip()))
    except ValueError:
        return str(s).strip()

def correlate(ips, subs_path, do_dig, jobs):
    """Return (ptrs, ip_to_subs, unmatched, shaky)."""
    ipset = {_canon_ip(i): i for i in ips}
    ip_to_subs = defaultdict(list)
    unmatched = []
    if subs_path:
        records = solve_subs(subs_path)
        idx = defaultdict(list)
        for name, targets in records:
            idx[name].extend(targets)
        cache = {}
        for name in dict.fromkeys(n for n, _ in records):
            hits, ok = resolve_chain(name, idx, do_dig, cache)
            matched = [ipset[_canon_ip(h)] for h in hits if _canon_ip(h) in ipset]
            for ip in matched:
                ip_to_subs[ip].append(name)
            if not matched:
                kind = "out-of-scope" if hits else ("unresolved" if ok
                                                    else "lookup_failed")
                unmatched.append((kind, name, sorted(hits)))
    with ThreadPoolExecutor(max_workers=max(1, jobs)) as pool:
        results = list(pool.map(ptr_lookup, ips))
    ptrs = {ip: names for ip, names, _ in results}
    shaky = [ip for ip, names, confident in results if not names and not confident]
    return ptrs, ip_to_subs, unmatched, shaky
def all_fqdns(ips, ptrs, ip_to_subs):
    """Deduped set of every in-scope FQDN found from PTRs and matched subs."""
    return sorted({n for ip in ips for n in ptrs.get(ip, [])} |
                  {n for subs in ip_to_subs.values() for n in subs})

def _merge_seed_fqdns(fqdns, seeds):
    """Union caller-supplied seed FQDNs into the discovered-FQDN pool."""
    extra = {norm(s) for s in (seeds or []) if s and not is_ip(str(s))}
    return sorted(set(fqdns) | extra)
"""URL probing via httpx, with a raw-socket fallback."""
Result = namedtuple("Result", "host url code note")
DEFAULT_PORTS = "80,443,8080,8443,8000,8008,8888,3000,5000,7001,9000,9090,81,4443,9443"
_FALLBACK_PORTS = [
    (443, "https"),
    (80, "http"),
]
SOCKET_TIMEOUT = 6
def canon_host(host):
    """Normalize a host, treating www. as the same host."""
    h = (host or "").lower().strip().rstrip(".")
    return h[4:] if h.startswith("www.") else h
def url_parts(url):
    m = re.match(r"(https?)://([^/:?#]+)(?::(\d+))?", url or "", re.I)
    if not m:
        return "", "", None
    return m.group(1).lower(), m.group(2).lower(), (int(m.group(3)) if m.group(3) else None)
def origin_url(scheme, host, port):
    if port and not ((scheme == "https" and port == 443) or (scheme == "http" and port == 80)):
        return f"{scheme}://{host}:{port}"
    return f"{scheme}://{host}"
def coagula_baseline_urls(fqdns, run_gate, jobs, ipset=None):
    """The write-time in-scope resolution gate.

    Returns (in_scope, out_of_scope, unresolved, lookup_failed).
    """
    ipset = {_canon_ip(i) for i in (ipset or ())}
    def classify(name):
        recs_list, ok = a_lookup_status(name)
        if not ok:
            return name, "lookup_failed", set()
        recs = set(recs_list)
        if not recs:
            return name, "unresolved", set()
        if {_canon_ip(r) for r in recs} & ipset:
            return name, "in_scope", recs
        return name, "out_of_scope", recs
    in_scope, out_of_scope, unresolved, lookup_failed = [], [], [], []
    if run_gate:
        with ThreadPoolExecutor(max_workers=max(1, jobs)) as pool:
            verdicts = list(pool.map(classify, fqdns))
        for name, verdict, recs in verdicts:
            if verdict == "in_scope":
                in_scope.append(name)
            elif verdict == "out_of_scope":
                out_of_scope.append((name, sorted(recs)))
            elif verdict == "lookup_failed":
                lookup_failed.append(name)
            else:
                unresolved.append(name)
    else:
        in_scope = list(fqdns)
    return in_scope, out_of_scope, unresolved, lookup_failed
def resolve_httpx_bin(explicit=None):
    """Find the ProjectDiscovery httpx binary, or None."""
    if explicit:
        return explicit if (shutil.which(explicit) or os.path.isfile(explicit)) else None
    go_bin = os.path.expanduser("~/go/bin/httpx")
    if os.path.isfile(go_bin) and _is_projectdiscovery_httpx(go_bin):
        return go_bin
    if shutil.which("httpx") and _is_projectdiscovery_httpx("httpx"):
        return "httpx"
    if shutil.which("httpx-toolkit") and _is_projectdiscovery_httpx("httpx-toolkit"):
        return "httpx-toolkit"
    return None
def _httpx_cmd(binary, list_path, ports, threads, timeout, retries, rate):
    cmd = [binary, "-l", list_path, "-json", "-silent", "-nc",
           "-sc", "-location", "-title", "-fhr",
           "-ports", ports, "-threads", str(threads),
           "-timeout", str(timeout), "-retries", str(retries)]
    if rate:
        cmd += ["-rate-limit", str(rate)]
    return cmd
def _iter_json(lines):
    for line in lines:
        line = line.strip()
        if line:
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                continue
def _rec_field(rec, *keys):
    """First present, non-empty value among keys."""
    for k in keys:
        v = rec.get(k)
        if v not in (None, ""):
            return v
    return None
def _classify(rec):
    """Convert one httpx JSON record into a Result."""
    asked = _rec_field(rec, "input", "host") or ""
    asked_host = canon_host(re.sub(r"^https?://", "", str(asked)).split(":")[0].split("/")[0])
    url = _rec_field(rec, "url") or ""
    scheme, host, port = url_parts(url)
    if not host:
        return None
    code = str(_rec_field(rec, "status_code", "status-code") or "")
    final = _rec_field(rec, "final_url", "final-url", "location") or url
    _, fhost, _ = url_parts(final if re.match(r"https?://", str(final) or "") else url)
    fhost = fhost or host
    origin = origin_url(scheme, host, port)
    ref = asked_host or host
    if canon_host(fhost) != canon_host(ref):
        return Result(ref, origin, code, f"redirects to {final}")
    return Result(ref, origin, code, "")
def _is_projectdiscovery_httpx(binary="httpx"):
    """True if the binary is the ProjectDiscovery (Go) httpx."""
    try:
        r = subprocess.run([binary, "-version"], capture_output=True, text=True, errors="replace", timeout=10)
        blob = (r.stdout + r.stderr).lower()
        return "projectdiscovery" in blob
    except (FileNotFoundError, OSError, subprocess.TimeoutExpired):
        return False
def probe_with_httpx(list_path, ports, threads, timeout, retries, rate, binary):
    if not os.path.isfile(list_path):
        raise RuntimeError(f"FQDN list not found at {list_path} (reconx should have "
                           f"written it - this is a bug, not your input)")
    if os.path.getsize(list_path) == 0:
        raise RuntimeError(f"FQDN list {list_path} is empty - no in-scope FQDNs were "
                           f"found to probe, so there is nothing for httpx to do")
    cmd = _httpx_cmd(binary, list_path, ports, threads, timeout, retries, rate)
    print("running: " + " ".join(cmd), file=sys.stderr)
    proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
    if proc.returncode != 0 and not proc.stdout.strip():
        raise RuntimeError(f"{binary} exited {proc.returncode}. Its stderr was:\n"
                           f"{proc.stderr.strip() or '(no stderr)'}")
    out = []
    for rec in _iter_json(proc.stdout.splitlines()):
        r = _classify(rec)
        if r:
            out.append(r)
    return out
def solve_httpx_json(path):
    """Build Results from a captured httpx -json file."""
    out = []
    with open(path, errors="replace") as fh:
        for rec in _iter_json(fh):
            r = _classify(rec)
            if r:
                out.append(r)
    return out
def _tcp_connect(host, port, timeout):
    try:
        return socket.create_connection((host, port), timeout=timeout)
    except OSError:
        return None
def _read_status_line(sock, timeout):
    """Read until at least the status line or the peer closes."""
    sock.settimeout(timeout)
    buf = b""
    try:
        while len(buf) < 16 and b"\n" not in buf:
            chunk = sock.recv(64)
            if not chunk:
                break
            buf += chunk
    except OSError:
        return buf
    return buf
def _speaks_http_plain(sock, host, timeout):
    """Send a minimal HTTP/1.1 request; True if a valid HTTP status line comes back."""
    try:
        sock.settimeout(timeout)
        req = (f"GET / HTTP/1.1\r\nHost: {host}\r\n"
               f"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36\r\nConnection: close\r\n\r\n").encode()
        sock.sendall(req)
    except OSError:
        return False
    data = _read_status_line(sock, timeout)
    return data[:5] == b"HTTP/"
def _speaks_http_tls(host, port, timeout):
    """Wrap the socket in TLS (cert validation off) and probe HTTP."""
    raw = _tcp_connect(host, port, timeout)
    if raw is None:
        return False
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with ctx.wrap_socket(raw, server_hostname=host) as tls:
            return _speaks_http_plain(tls, host, timeout)
    except (ssl.SSLError, OSError):
        try:
            raw.close()
        except OSError:
            pass
        return False
def _port_serves_web(host, port, scheme, timeout=SOCKET_TIMEOUT):
    if scheme == "https":
        return _speaks_http_tls(host, port, timeout)
    sock = _tcp_connect(host, port, timeout)
    if sock is None:
        return False
    try:
        return _speaks_http_plain(sock, host, timeout)
    finally:
        try:
            sock.close()
        except OSError:
            pass
def _probe_socket_all(host, ports):
    """Return every (scheme, port) on this host that answers HTTP."""
    found = []
    for port, scheme in ports:
        if _port_serves_web(host, port, scheme):
            found.append(Result(canon_host(host), origin_url(scheme, host, port),
                                "", f"open:{port}"))
    return found or [Result(canon_host(host), None, "", "no open web port")]
def probe_with_sockets(hosts, jobs):
    results = []
    with ThreadPoolExecutor(max_workers=max(1, jobs)) as pool:
        for group in pool.map(lambda h: _probe_socket_all(h, _FALLBACK_PORTS), hosts):
            results.extend(group)
    return results
"""File writing."""
def fix_results_tsv(path, ips, ptrs, ip_to_subs, tag, marker, keep_empty):
    """Write an IP-keyed table. Returns (dead_ips, matched_row_count)."""
    dead, matched = [], 0
    with open(path, "w") as fh:
        for ip in ips:
            cols, seen = [], set()
            for n in ptrs.get(ip, []):
                if n not in seen:
                    seen.add(n); cols.append(f"ptr={n}" if tag else n)
            subs = sorted(set(ip_to_subs.get(ip, [])))
            if subs:
                matched += 1
            for n in subs:
                if n not in seen:
                    seen.add(n); cols.append(f"sub={n}" if tag else n)
            if not cols:
                dead.append(ip)
                if not keep_empty:
                    continue
            fh.write(ip + "\t" + "\t".join(cols or [marker]) + "\n")
    return dead, matched
def fix_lines(path, lines):
    with open(path, "w") as fh:
        for line in lines:
            fh.write(line + "\n")
def split_enrichment(results):
    """Partition Results into extra_urls, forbidden_urls, and redirects buckets."""
    extra, forbidden, redirects = [], [], []
    for r in results:
        if r.url is None:
            continue
        extra.append(r.url)
        if r.note.startswith("redirects to "):
            redirects.append((r.url, r.note))
        if r.code == "403":
            forbidden.append(r.url)
    return {
        "extra_urls": sorted(set(extra)),
        "forbidden_urls": sorted(set(forbidden)),
        "redirects": sorted(set(redirects)),
    }
"""CLI: correlate an IP list with subfinder output, then probe FQDNs to URLs."""
OUTPUT_NAMES = {
    "results": "results.tsv",
    "urls": "urls.txt",
    "rejected": "rejected.txt",
    "unreliable": "unreliable.txt",
    "forbidden": "403.txt",
    "redirects": "redirects.txt",
    "fqdns": "fqdns.txt",
    "unresolved": "unresolved.txt",
    "lookup_failed": "lookup_failed.txt",
    "no_http_response": "no_http_response.txt",
    "targets_expanded": "targets_expanded.txt",
    "out_of_scope": "out-of-scope.txt",
}
def _looks_like_ips(path, sample=20):
    hits = seen = 0
    try:
        with open(path, errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                seen += 1
                if is_ip(line.split()[0].split(",")[0].strip("[]")):
                    hits += 1
                if seen >= sample:
                    break
    except OSError:
        return False
    return bool(seen) and hits / seen > 0.7
def _pick(prompt, candidates):
    if candidates:
        print(prompt)
        for i, c in enumerate(candidates, 1):
            print(f"  {i}) {os.path.basename(c)}")
        print("  0) enter a different path")
        while True:
            choice = input("  choice: ").strip()
            if choice == "0":
                break
            if choice.isdigit() and 1 <= int(choice) <= len(candidates):
                return candidates[int(choice) - 1]
            print("  ...pick a number from the list.")
    while True:
        path = os.path.expanduser(input(f"  {prompt} (full path): ").strip())
        if os.path.isfile(path):
            return path
        print(f"  ...no file at {path}")
def interactive():
    print(f"=== reconx {__version__} interactive setup ===")
    while True:
        in_dir = os.path.expanduser(input("Folder holding the IP list and subdomain file: ").strip())
        if os.path.isdir(in_dir):
            break
        print(f"  ...no folder at {in_dir}")
    files = [os.path.join(in_dir, f) for f in sorted(os.listdir(in_dir))
             if os.path.isfile(os.path.join(in_dir, f))]
    ip_guesses = [f for f in files if _looks_like_ips(f)]
    print("\n-- which file is the IP list?")
    ip_file = _pick("IP list", ip_guesses or files)
    print("\n-- which file is the subdomain (subfinder) list?")
    sub_file = _pick("subdomain list", [f for f in files if f != ip_file])
    while True:
        out_dir = os.path.expanduser(input("\nFolder to write outputs into: ").strip())
        try:
            os.makedirs(out_dir, exist_ok=True)
            break
        except OSError as e:
            print(f"  ...can't use that folder ({e})")
    j = input("Parallel DNS lookups [5]: ").strip()
    ns = argparse.Namespace(
        ips=ip_file, subs=sub_file, outdir=out_dir,
        jobs=int(j) if j.isdigit() else 5,
        resolve=True, tag=False, keep_empty=False, no_scope_check=False,
        marker="NO_PTR", ports=DEFAULT_PORTS, threads=50, timeout=10,
        retries=2, rate=0, no_probe=False, json_in=None, httpx_bin=None,
    )
    print(f"\nReading {os.path.basename(ip_file)} + {os.path.basename(sub_file)} "
          f"-> outputs into {out_dir}\n")
    return ns
def coagula_parser():
    p = argparse.ArgumentParser(prog="reconx",
                                description="Correlate IPs+subdomains, probe FQDNs to URLs (httpx-backed).")
    p.add_argument("-i", "--ips", help="IP list, one per line")
    p.add_argument("-s", "--subs", help="subfinder/dnsx output file")
    p.add_argument("-O", "--outdir", help="folder for all output files")
    p.add_argument("-j", "--jobs", type=int, default=5,
                   help="parallel DNS lookup workers (default: 5). DNS calls are "
                        "additionally rate-paced globally, so raising this won't "
                        "burst the resolver.")
    p.add_argument("--resolve", action="store_true",
                   help="dig CNAME chains the subfinder file can't close on its own")
    p.add_argument("--tag", action="store_true", help="prefix names ptr=/sub= in results.tsv")
    p.add_argument("--keep-empty", action="store_true",
                   help="keep no-name IPs in results.tsv (default: only in rejected.txt)")
    p.add_argument("--marker", default="NO_PTR", help="placeholder for empty rows if kept")
    p.add_argument("--no-scope-check", dest="no_scope_check", action="store_true",
                   help="skip the write-time in-scope re-resolution gate (default: "
                        "gate ON - a name is written only if it re-resolves to a "
                        "target IP)")
    p.add_argument("--httpx-bin", dest="httpx_bin",
                   help="path/name of the ProjectDiscovery httpx binary "
                        "(default: auto-detect ~/go/bin/httpx, then PATH httpx)")
    p.add_argument("--no-probe", action="store_true",
                   help="scope-gate and list in-scope FQDNs only; skip httpx "
                        "(urls.txt is httpx-authored, so it will be empty)")
    p.add_argument("--ports", default=DEFAULT_PORTS, help=f"httpx -ports (default: {DEFAULT_PORTS})")
    p.add_argument("--threads", type=int, default=50, help="httpx threads (default: 50)")
    p.add_argument("--timeout", type=int, default=10, help="httpx timeout s (default: 10)")
    p.add_argument("--retries", type=int, default=2, help="httpx retries (default: 2)")
    p.add_argument("--rate", type=int, default=0, help="httpx rate-limit req/s (0=default)")
    p.add_argument("--json-in", dest="json_in",
                   help="parse a captured httpx -json file instead of probing live (testing)")
    return p
def run_pipeline(ns):
    out = lambda key: os.path.join(ns.outdir, OUTPUT_NAMES[key])
    os.makedirs(ns.outdir, exist_ok=True)
    ips, expanded_from_cidr = imbibe_ips(ns.ips)
    if not ips:
        sys.exit("No IPs found in input.")
    if expanded_from_cidr:
        fix_lines(out("targets_expanded"), ips)
        print(f"targets: expanded CIDR blocks -> {len(ips)} individual IPs "
              f"written to {out('targets_expanded')}", file=sys.stderr)
    ptrs, ip_to_subs, unmatched, shaky = correlate(ips, ns.subs, ns.resolve, ns.jobs)
    dead_ips, matched = fix_results_tsv(
        out("results"), ips, ptrs, ip_to_subs, ns.tag, ns.marker, ns.keep_empty)
    fix_lines(out("rejected"), dead_ips)
    fix_lines(out("unreliable"), shaky)
    fqdns = all_fqdns(ips, ptrs, ip_to_subs)
    fqdns = _merge_seed_fqdns(fqdns, getattr(ns, "seed_fqdns", None))
    fix_lines(out("fqdns"), fqdns)
    print(f"correlation: {len(ips)} IPs, {matched} enriched, {len(dead_ips)} rejected, "
          f"{len(unmatched)} subfinder entries out-of-scope/unresolved, "
          f"{len(fqdns)} FQDNs to probe", file=sys.stderr)
    run_gate = not getattr(ns, "no_scope_check", False)
    in_scope_fqdns, out_of_scope, unresolved_fqdns, lookup_failed = coagula_baseline_urls(
        fqdns, run_gate, ns.jobs, ipset=set(ips))
    # Fold in the correlation-stage out-of-scope/unresolved subs.
    oos_by_name = {}
    for name, recs in out_of_scope:
        oos_by_name.setdefault(name, list(recs))
    corr_unresolved, corr_lookup_failed = [], []
    for kind, name, recs in unmatched:
        if kind == "out-of-scope":
            oos_by_name.setdefault(name, list(recs))
        elif kind == "lookup_failed":
            corr_lookup_failed.append(name)
        else:
            corr_unresolved.append(name)
    held_back = sorted(set(unresolved_fqdns) | set(corr_unresolved) | set(oos_by_name))
    fix_lines(out("unresolved"), held_back)
    with open(out("out_of_scope"), "w") as fh:
        for name in sorted(oos_by_name):
            fh.write(f"{name}\t{','.join(oos_by_name[name])}\n")
    fix_lines(out("lookup_failed"), sorted(set(lookup_failed) | set(corr_lookup_failed)))
    if run_gate:
        print(f"scope gate: {len(in_scope_fqdns)} FQDNs in scope "
              f"({len(out_of_scope)} resolved out-of-scope, "
              f"{len(unresolved_fqdns)} resolved to no record, "
              f"{len(lookup_failed)} lookup FAILED/timed out -> "
              f"{out('lookup_failed')} (retry these))",
              file=sys.stderr)
    else:
        print(f"scope gate DISABLED (--no-scope-check): trusting correlation, "
              f"{len(in_scope_fqdns)} in-scope FQDNs.", file=sys.stderr)
    if ns.no_probe:
        fix_lines(out("urls"), [])
        fix_lines(out("forbidden"), [])
        fix_lines(out("redirects"), [])
        fix_lines(out("no_http_response"), sorted(in_scope_fqdns))
        print(f"--no-probe: no scheme confirmation, so urls.txt is empty. "
              f"{len(in_scope_fqdns)} in-scope FQDNs -> {out('no_http_response')}; "
              f"run without --no-probe to author urls.txt.", file=sys.stderr)
        return
    explicit = getattr(ns, "httpx_bin", None)
    if ns.json_in:
        results = solve_httpx_json(ns.json_in)
        source = f"captured json ({ns.json_in})"
    else:
        binary = resolve_httpx_bin(explicit)
        # Probe the in-scope FQDNs and the bare in-scope IPs.
        scope_ip_probes = sorted({_canon_ip(i) for i in ips})
        probe_targets = sorted(set(in_scope_fqdns) | set(scope_ip_probes))
        _in_scope_file = os.path.join(ns.outdir, "fqdns_in_scope.txt")
        fix_lines(_in_scope_file, probe_targets)
        if binary:
            try:
                results = probe_with_httpx(_in_scope_file, ns.ports, ns.threads,
                                           ns.timeout, ns.retries, ns.rate, binary)
                source = binary
            except RuntimeError as e:
                print(f"httpx error: {e}\nfalling back to socket prober", file=sys.stderr)
                results = probe_with_sockets(probe_targets, ns.threads)
                source = "socket-fallback"
        else:
            print("no real ProjectDiscovery (Go) httpx found. Looked for "
                  "~/go/bin/httpx, then a verified 'httpx' on PATH, then "
                  "httpx-toolkit. Pass --httpx-bin <path> to point at your Go "
                  "build. Using socket fallback for this run.", file=sys.stderr)
            results = probe_with_sockets(probe_targets, ns.threads)
            source = "socket-fallback"
    enrich = split_enrichment(results)
    in_scope_hosts = ({canon_host(n) for n in in_scope_fqdns}
                      | {_canon_ip(i) for i in ips})

    def host_in_scope(u):
        return canon_host(url_parts(u)[1]) in in_scope_hosts

    extra_in_scope = [u for u in enrich["extra_urls"] if host_in_scope(u)]
    forbidden_in_scope = [u for u in enrich["forbidden_urls"] if host_in_scope(u)]
    redirects_in_scope = [(u, note) for (u, note) in enrich["redirects"] if host_in_scope(u)]
    final_urls = sorted(set(extra_in_scope) | set(forbidden_in_scope))
    fix_lines(out("urls"), final_urls)
    fix_lines(out("forbidden"), sorted(set(forbidden_in_scope)))
    confirmed_hosts = {canon_host(url_parts(u)[1]) for u in final_urls}
    no_response = sorted(n for n in in_scope_fqdns
                         if canon_host(n) not in confirmed_hosts)
    fix_lines(out("no_http_response"), no_response)
    with open(out("redirects"), "w") as fh:
        for url, note in redirects_in_scope:
            fh.write(f"{url}\t{note}\n")
    print(f"probing via {source}: urls.txt has {len(final_urls)} confirmed URLs "
          f"({len(set(forbidden_in_scope))} were 403, "
          f"{len(redirects_in_scope)} redirect off-host); "
          f"{len(no_response)} in-scope FQDNs got no HTTP response -> "
          f"{out('no_http_response')}; "
          f"{len(unresolved_fqdns)} did not resolve, "
          f"{len(out_of_scope)} resolved out-of-scope", file=sys.stderr)
def ignite():
    p = coagula_parser()
    if len(sys.argv) == 1 and sys.stdin.isatty():
        ns = interactive()
    else:
        ns = p.parse_args()
        if not (ns.ips and ns.outdir):
            p.error("need -i/--ips and -O/--outdir (or run with no args for interactive mode)")
    run_pipeline(ns)
if __name__ == "__main__":
    ignite()

def run_host_validation(ips_file, subs_file, outdir, *, resolve=True,
                        no_probe=False, no_scope_check=False, httpx_bin=None,
                        json_in=None, jobs=5, ports=None, threads=50,
                        timeout=10, retries=2, rate=0, tag=False,
                        keep_empty=False, marker="NO_PTR", seed_fqdns=None):
    """Run the host-validation pipeline and return a result dict."""
    import os as _os
    ns = coagula_parser().parse_args([])
    ns.ips = str(ips_file)
    ns.subs = str(subs_file) if subs_file else None
    ns.outdir = str(outdir)
    ns.resolve = resolve
    ns.no_probe = no_probe
    ns.no_scope_check = no_scope_check
    ns.httpx_bin = httpx_bin
    ns.json_in = json_in
    ns.jobs = jobs
    ns.ports = ports if ports is not None else DEFAULT_PORTS
    ns.threads = threads
    ns.timeout = timeout
    ns.retries = retries
    ns.rate = rate
    ns.tag = tag
    ns.keep_empty = keep_empty
    ns.marker = marker
    ns.seed_fqdns = list(seed_fqdns or [])

    urls_path = _os.path.join(ns.outdir, OUTPUT_NAMES["urls"])
    forbidden_path = _os.path.join(ns.outdir, OUTPUT_NAMES["forbidden"])

    _fail = {"outdir": ns.outdir, "urls": urls_path,
             "forbidden": forbidden_path, "ok": False}
    try:
        ips, _ = imbibe_ips(ns.ips)
    except (FileNotFoundError, OSError):
        return _fail
    except SystemExit as e:
        print(f"[host_validation] invalid scope file, skipping: {e}",
              file=sys.stderr)
        return _fail
    if not ips:
        return _fail

    try:
        run_pipeline(ns)
    except SystemExit as e:
        print(f"[host_validation] run aborted, skipping: {e}", file=sys.stderr)
        return _fail
    return {"outdir": ns.outdir, "urls": urls_path,
            "forbidden": forbidden_path, "ok": True}
