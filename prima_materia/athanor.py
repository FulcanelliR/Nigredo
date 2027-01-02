"""Pipeline, the active-scan engine (Phase 0)."""
from __future__ import annotations

import json
import sys
from dataclasses import asdict
from pathlib import Path

from .canon import Config
from .limbus import ScopeGuard, ScopeViolation
from .fornax import PhaseRunner
from . import nmap_parser
from . import separation as classifier
from .sonde import probe_endpoint
from .apparatus import (ToolConfig, emit_target_files, run_nuclei,
                    run_feroxbuster, run_testssl, run_sns, run_sshaudit)

def _looks_like_ip(s: str) -> bool:
    """True if s is a bare IPv4/IPv6 address (not a CIDR or hostname)."""
    import ipaddress
    try:
        ipaddress.ip_address(s.strip())
        return True
    except ValueError:
        return False

def _dig_ipv4(fqdn: str, command_log=None) -> list[str]:
    """Resolve a FQDN's IPv4 A records."""
    import shutil, subprocess, socket
    ips: list[str] = []
    if shutil.which("dig"):
        try:
            if command_log:
                with open(command_log, "a") as log:
                    log.write(f"dig +short A {fqdn}\n")
            out = subprocess.run(["dig", "+short", "A", fqdn],
                                 capture_output=True, text=True, errors="replace", timeout=15)
            for line in out.stdout.splitlines():
                line = line.strip()
                if _looks_like_ip(line) and ":" not in line:
                    ips.append(line)
        except (subprocess.SubprocessError, OSError):
            pass
    if not ips:
        try:
            for res in socket.getaddrinfo(fqdn, None, socket.AF_INET):
                ip = res[4][0]
                if ip not in ips:
                    ips.append(ip)
        except (socket.gaierror, OSError):
            pass
    return ips

def _dig_reverse(ip: str, command_log=None) -> list[str]:
    """Reverse-resolve an IP to PTR hostname(s)."""
    import shutil, subprocess, socket
    names: list[str] = []
    if shutil.which("dig"):
        try:
            if command_log:
                with open(command_log, "a") as log:
                    log.write(f"dig -x {ip}\n")
            out = subprocess.run(["dig", "+short", "-x", ip],
                                 capture_output=True, text=True, errors="replace", timeout=15)
            for line in out.stdout.splitlines():
                line = line.strip().rstrip(".")
                if line:
                    names.append(line)
        except (subprocess.SubprocessError, OSError):
            pass
    if not names:
        try:
            host, _aliases, _ = socket.gethostbyaddr(ip)
            if host:
                names.append(host.rstrip("."))
        except (socket.herror, socket.gaierror, OSError):
            pass
    return names

def _has_real_targets(path: str | Path) -> bool:
    """True if path holds at least one real target line."""
    from .apparatus import _file_has_real_targets
    return _file_has_real_targets(path)

def _load_lines(path: str | Path) -> list[str]:
    out = []
    for raw in Path(path).read_text(errors="replace").splitlines():
        line = raw.strip()
        if line and not line.startswith("#"):
            out.append(line)
    return out


# ---------------------------------------------------------------------------
# Insertion B seam (opt-in cross-signal candidate layer, Tier 2 live feedback).
# Module-level and dependency-injected so the scope / budget wrapper and the stage
# wiring are unit-testable with a synthetic fetch and no network. The pipeline calls
# run_feedback_stage after ffuf and before feroxbuster; see Pipeline.run.
# ---------------------------------------------------------------------------

def _candidate_http_fetch(url: str, proxy: str = "", timeout: float = 8.0):
    """Status-PRESERVING HTTP GET for the candidate soft-404 probe path ONLY.

    The shared apispec_tool._fetch collapses every non-2xx (and every timeout /
    refused redirect) to (None, ""), which the soft-404 gate cannot tell apart from a
    genuine 404 - so a real 401/403/405/500 hit (the protected dirs most worth
    expanding) would be silently dropped, and a throttled host would mint a false
    "empty" baseline that disables the gate (MUST-FIX #3). This probe-local fetch
    instead KEEPS the real status: an HTTPError returns (e.code, body); only a genuine
    connection failure / timeout / refused redirect returns (None, "") so the gate
    fails closed. It reuses the shared web stack's behavior (same-host redirects,
    browser UA, optional proxy, per-request timeout) without touching _fetch's
    contract for run_apispec. The response body is bounded (1 MiB) - a fingerprint
    needs no more, and it caps a tarpit's memory. Returns (status, body)."""
    import urllib.request
    import urllib.error
    from .apispec_tool import _UA

    class _SameHostRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            import urllib.parse as _up
            try:
                if _up.urlparse(newurl).hostname == _up.urlparse(req.full_url).hostname:
                    return super().redirect_request(req, fp, code, msg, headers, newurl)
            except Exception:  # noqa: BLE001
                pass
            return None

    handlers = [_SameHostRedirect()]
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, headers={"User-Agent": _UA, "Accept": "*/*"})
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.read(1048576).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        # a REAL non-2xx: keep the status so 403/500 stays distinct from the 404 wildcard
        try:
            body = e.read(1048576).decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            body = ""
        return e.code, body
    except Exception:  # noqa: BLE001
        # genuine connection failure / timeout / refused redirect: fail closed
        return None, ""


def _candidate_fetch_adapter(proxy: str = "", timeout: float = 8.0):
    """Shape the status-preserving probe fetch into the (status, body, location) tuple
    the soft-404 probe consumes. Location stays '' (the stack does not surface the
    redirect Location, so the wildcard check runs on status + length + body signature;
    documented seam, and the salt dispute helpers are deliberately left untouched)."""
    def fetch(url: str):
        status, body = _candidate_http_fetch(url, proxy=proxy, timeout=timeout)
        return status, (body or ""), ""
    return fetch


def build_candidate_probe(fetch_fn, base_domains, scope, *, max_requests: int = 0,
                          budget_exceeded=None, max_consecutive_none: int = 0):
    """Wrap a low-level fetch into the scope-bounded, budget-capped probe_fn that
    candidate_gen.run_feedback_mining injects into its gate-first soft-404 check.

    Scope (MUST-FIX #4): a URL whose host is not admitted by the STRICT probe gate
    (candidate_gen._probe_host_allowed - scope ALONE when a scope is set, never looser
    than the authorization list; with no constraint at all, nothing) is NEVER fetched;
    the probe returns None.
    Bounds (R6): `max_requests` is a PER-ORIGIN request cap (not the list-size knob
    candidate_per_host_cap); once an origin has spent it, further probes to that origin
    short-circuit to None. The optional budget_exceeded() wall-clock gate and the
    max_consecutive_none tarpit backstop (abort after N straight failed/None fetches)
    also short-circuit to None. fetch_fn is injected so this wrapper is unit-testable
    with a counting synthetic fetch and no network."""
    from . import germination as candidate_gen
    doms = list(base_domains or [])
    per_origin: dict = {}
    state = {"none_streak": 0}

    def probe(url: str):
        host = candidate_gen._host_of(url)
        if not candidate_gen._probe_host_allowed(host, doms, scope):
            return None
        if callable(budget_exceeded) and budget_exceeded():
            return None
        if max_consecutive_none and state["none_streak"] >= max_consecutive_none:
            return None
        origin = candidate_gen._origin_of(url)
        if max_requests and per_origin.get(origin, 0) >= max_requests:
            return None
        per_origin[origin] = per_origin.get(origin, 0) + 1
        try:
            status, body, location = fetch_fn(url)
        except Exception:  # noqa: BLE001
            state["none_streak"] += 1
            return None
        if status is None:
            # a genuine connection failure / timeout: count it toward the tarpit
            # backstop and fail closed (no fabricated empty response)
            state["none_streak"] += 1
            return None
        state["none_streak"] = 0
        body = body or ""
        return {"status": status, "body": body, "length": len(body),
                "location": location or ""}

    return probe


def _build_live_probe(tc, base_domains, scope, proxy: str = ""):
    """Assemble the production live probe: the status-preserving web fetch, bounded by
    (R6) a SMALL per-origin request cap of its own (candidate_probe_max_requests, NOT
    the list-size knob candidate_per_host_cap), a consecutive-failure tarpit backstop
    (candidate_probe_max_consecutive_none), and a wall-clock gate that reuses the
    engagement's feroxbuster_client_time_budget when set and otherwise falls back to a
    sane default (candidate_probe_time_budget) so a tarpit cannot stall the scan for
    hours. Returns None (refusing to probe) when there is NO scope and NO base_domains,
    so the only live-HTTP code here never hits an unconstrained host (MUST-FIX #4)."""
    import time as _time
    doms = list(base_domains or [])
    if not doms and scope is None:
        return None
    timeout = float(getattr(tc, "feroxbuster_timeout", 7) or 7) or 8.0
    fetch_fn = _candidate_fetch_adapter(proxy=proxy, timeout=timeout)
    budget_s = 0
    try:
        from .apparatus import _parse_duration_seconds
        budget_s = _parse_duration_seconds(
            getattr(tc, "feroxbuster_client_time_budget", "") or "")
        if not budget_s or budget_s <= 0:
            budget_s = _parse_duration_seconds(
                getattr(tc, "candidate_probe_time_budget", "10m") or "10m")
    except Exception:  # noqa: BLE001
        budget_s = 0
    budget_exceeded = None
    if budget_s and budget_s > 0:
        start = _time.monotonic()

        def budget_exceeded():  # noqa: F811
            return (_time.monotonic() - start) >= budget_s
    max_requests = int(getattr(tc, "candidate_probe_max_requests", 300) or 0)
    max_none = int(getattr(tc, "candidate_probe_max_consecutive_none", 10) or 0)
    return build_candidate_probe(fetch_fn, doms, scope,
                                 max_requests=max_requests,
                                 budget_exceeded=budget_exceeded,
                                 max_consecutive_none=max_none)


def run_feedback_stage(tc, outdir, web_pool, ffuf_hits, *, base_domains=None,
                       scope=None, isolate=None, dry_run: bool = False,
                       probe_fn=None, proxy: str = ""):
    """Insertion B (Tier 2): run the candidate-gen live-hit feedback miner, isolated.

    No-op (returns None) unless candidate_gen_enabled and candidate_feedback_enabled.
    Builds the scope-bounded, budget-capped live HTTP probe from the shared web fetch
    stack unless probe_fn is injected (the test seam). In a production dry-run with no
    injected probe the stage is skipped, so no live request is ever issued in a dry
    run. isolate is the pipeline _isolate wrapper (label, fn, *args, **kwargs); when
    None the miner runs directly (test seam). Returns run_feedback_mining's per-host
    summary dict, or None when skipped."""
    if not getattr(tc, "candidate_gen_enabled", False):
        return None
    if not getattr(tc, "candidate_feedback_enabled", True):
        return None
    if probe_fn is None:
        if dry_run:
            return None
        probe_fn = _build_live_probe(tc, base_domains, scope, proxy=proxy)
        if probe_fn is None:
            # no scope and no base_domains: refuse to issue any live probe (MUST-FIX #4)
            return None
    from . import germination as candidate_gen
    if isolate is None:
        return candidate_gen.run_feedback_mining(
            tc, outdir, web_pool, ffuf_hits, probe_fn,
            base_domains=base_domains, scope=scope)
    return isolate("candidate-feedback", candidate_gen.run_feedback_mining,
                   tc, outdir, web_pool, ffuf_hits, probe_fn,
                   base_domains=base_domains, scope=scope)


class Pipeline:
    def __init__(self, cfg: Config, dry_run: bool = False,
                 assume_yes: bool = False, correlate_domains=None,
                 nessus_file=None, nessus_files=None, ledger=None,
                 recon_domains_ref=None) -> None:
        self.cfg = cfg
        self.dry_run = dry_run
        self.assume_yes = assume_yes
        self.ledger = ledger
        self.correlate_domains = correlate_domains or []
        self.recon_domains_ref = {str(d).strip().lower()
                                  for d in (recon_domains_ref or []) if d}
        self._confirmed_redirect_hosts: set = set()
        files = list(nessus_files) if nessus_files else []
        if nessus_file and nessus_file not in files:
            files.append(nessus_file)
        self.nessus_files = [f for f in files if f]
        self.nessus_file = self.nessus_files[0] if self.nessus_files else None
        self.outdir = Path(cfg.output_dir) / cfg.engagement_name
        self.outdir.mkdir(parents=True, exist_ok=True)
        if self.ledger is None:
            from .tally import CreditLedger
            self.ledger = CreditLedger(self.outdir, caps={
                "snov": getattr(cfg, "snov_credit_cap", None),
                "grayhat": getattr(cfg, "grayhat_credit_cap", None),
                "shodan": getattr(cfg, "shodan_credit_cap", None),
                "serpapi": getattr(cfg, "serpapi_credit_cap", None),
                "dehashed": getattr(cfg, "dehashed_credit_cap", None),
            }, policy=getattr(cfg, "over_cap_policy", "decline"),
               prompt_timeout=getattr(cfg, "over_cap_prompt_timeout", 120))
        self.state_file = self.outdir / "state.json"
        self.runner = PhaseRunner(cfg, self.outdir, dry_run=dry_run)
        self.guard = ScopeGuard.from_file(cfg.scope_file)
        from .apparatus import coagula_tool_config
        self.tool_config = coagula_tool_config(cfg)
        self._subdomain_enrichment: dict = {}
        self._live_urls: list = []
        self._web_pool_ok: bool = False
        self._nessus_rich: dict = {}
        self._honeypot_ips: set = set()
        self._nessus_reconciled: dict = {}
        self._force_validate: dict = {}
        self._candidate_feedback_summary = None   # R8: keep the last feedback summary

    def _fwd_proxy(self) -> str:
        """The forwarding proxy for target-hitting HTTP tools."""
        try:
            from .aspect import answer, has_answer
            if has_answer("forward_proxy"):
                return answer("forward_proxy", "") or ""
        except Exception:  # noqa: BLE001
            pass
        return getattr(self.cfg, "forward_proxy", "") or ""

    def _takeover_targets(self):
        """Build the subdomain-TAKEOVER target list from SUBFINDER's discovered
        subdomains, a fundamentally different set from the fuzzer pool.

        Takeover testing looks for dangling/unclaimed DNS (CNAME -> deprovisioned
        S3/Azure/GitHub-Pages/etc.). The right candidates are the ENUMERATED
        subdomain NAMES, whether or not they currently resolve:
          - NXDOMAIN-but-enumerated names ARE the classic takeover case (a claimed
            subdomain whose backing service is gone), the old code DROPPED these.
          - dangling CNAMEs, kept.
        This is NOT the live-web pool the fuzzers use; feeding takeover the fuzzer
        pool (live IPs/hosts) and then filtering OUT non-resolving names inverted
        the whole point. nuclei's takeover templates fingerprint the service
        response, so they want the names, resolving or not.

        Sources: subdomains_<domain>.subfinder.txt (bare names) + the name column
        of subdomains_<domain>.clean.csv. Deduped. Returns a written file path, or
        None if no subdomains were discovered (takeover pass then skips).
        """
        names, seen = [], set()
        for p in sorted(self.outdir.glob("subdomains_*.subfinder.txt")):
            try:
                for ln in p.read_text(errors="replace").splitlines():
                    h = ln.strip().lower()
                    if h and not h.startswith("#") and h not in seen:
                        seen.add(h); names.append(h)
            except OSError:
                continue
        for p in sorted(self.outdir.glob("subdomains_*.clean.csv")):
            try:
                for ln in p.read_text(errors="replace").splitlines():
                    h = ln.split(",", 1)[0].strip().lower()
                    if h and h != "subdomain" and h not in seen:
                        seen.add(h); names.append(h)
            except OSError:
                continue
        if not names:
            return None
        out = self.outdir / "takeover_candidates.txt"
        out.write_text("\n".join(names) + "\n")
        print(f"[takeover] {len(names)} subdomain candidate(s) from subfinder "
              f"(dangling + NXDOMAIN-enumerated) -> {out.name}")
        return out

    def _scan_pool(self, web_urls_file):
        """The URL pool the intrusive web tools (nuclei/ffuf/feroxbuster/FunnelWeb/
        sns) actually scan. There is exactly ONE source now: WebGet's urls.txt
        (built by host validation, which already expanded CIDR and scope-confirmed
        every host). No fair-game filtering, no fallback pool, `web_urls_file`
        points at urls.txt. Returns the file if it holds real targets, else None
        (the caller prints a clear skip/stop and does not silently substitute
        another pool)."""
        src = Path(web_urls_file)
        return src if _has_real_targets(src) else None

    def _testssl_input(self, tls_endpoints_file, urls_file):
        """Build testssl's endpoint list = (A) UNION (B), deduped on host:port.

        A = the https:// endpoints from WebGet's urls.txt, trimmed to TLS only
            (drop http://, plaintext has no TLS to test), rewritten as host:port
            (default 443 when no explicit port). Gives testssl WebGet's superior
            FQDN<->IP correlation for the webapp side.
        B = the classifier's TLS group (tls_endpoints.txt): non-web TLS services
            (imaps/pop3s/smtps/ldaps/ftps + standard TLS ports) that WebGet can't
            know about because it's a webapp-only builder. This is the ONE place we
            still read nmap-derived data, non-web TLS ports are the single thing
            WebGet structurally can't produce.

        Returns a written file path, or None if nothing qualifies.
        """
        from urllib.parse import urlparse as _up
        eps, seen = [], set()

        def _add(host, port):
            if not host:
                return
            key = f"{host.lower()}:{port}"
            if key not in seen:
                seen.add(key)
                eps.append(key)

        up = Path(urls_file) if urls_file else None
        if up and up.is_file():
            for line in up.read_text(errors="replace").splitlines():
                u = line.strip()
                if not u or not u.lower().startswith("https://"):
                    continue
                pu = _up(u)
                _add((pu.hostname or "").lower(), pu.port or 443)

        tp = Path(tls_endpoints_file) if tls_endpoints_file else None
        if tp and tp.is_file():
            for line in tp.read_text(errors="replace").splitlines():
                s = line.strip()
                if not s:
                    continue
                host = s.split(":")[0].strip().lower()
                port = s.split(":")[1].strip() if ":" in s else "443"
                _add(host, port)

        if not eps:
            print("[scope] testssl: no in-scope TLS endpoints after WebGet union")
            return None
        out = self.outdir / "testssl_input.txt"
        out.write_text("\n".join(eps) + "\n")
        print(f"[scope] testssl: {len(eps)} TLS endpoint(s) "
              f"(WebGet https + non-web TLS from classifier)")
        return out

    def _follow_same_host(self) -> bool:
        """Follow same-host redirects (/ -> /login/)? Interview stash wins; else
        config; else False. Cross-host redirects are never followed regardless."""
        try:
            from .aspect import answer, has_answer
            if has_answer("follow_same_host_redirects"):
                return bool(answer("follow_same_host_redirects", False))
        except Exception:  # noqa: BLE001
            pass
        return getattr(self.cfg, "follow_same_host_redirects", False)

    def _run_stacked_scans(self, targets, state) -> None:
        """Run the extra TCP scan types (ACK/FIN/NULL/Xmas), each behind a gate,
        and merge any open/unfiltered ports they find into the host results."""
        from .apparatus import _confirm
        cfg = self.cfg
        stack = [
            ("ack", cfg.stack_ack, self.runner.ack_sweep,
             "ACK scan (-sA: map firewall filtering)"),
            ("fin", cfg.stack_fin, self.runner.fin_sweep,
             "FIN scan (-sF: sneak past stateless SYN filters)"),
            ("null", cfg.stack_null, self.runner.null_sweep,
             "NULL scan (-sN: no-flag probe past filters)"),
            ("xmas", cfg.stack_xmas, self.runner.xmas_sweep,
             "Xmas scan (-sX: FIN/PSH/URG probe past filters)"),
        ]
        for tag, enabled, fn, label in stack:
            if not enabled:
                continue
            if not _confirm(f"Run stacked {label}?", self.assume_yes):
                print(f"[stack] {tag} skipped by operator")
                continue
            self.metrics.start(f"nmap-{tag}")
            print(f"[stack] running {label} over {len(targets)} host(s)")
            try:
                xml = fn(targets)
                found = nmap_parser.parse(xml)
                merged = 0
                for h in found:
                    new_ports = [str(p.portid) for p in h.ports
                                 if p.state in ("open", "open|filtered", "unfiltered")]
                    if not new_ports:
                        continue
                    info = state["results"].setdefault(h.address, {
                        "address": h.address, "hostnames": [],
                        "open_ports": "", "filtered_count": 0})
                    existing = set(filter(None, info.get("open_ports", "").split(",")))
                    before = len(existing)
                    existing.update(new_ports)
                    if len(existing) > before:
                        info["open_ports"] = ",".join(sorted(existing, key=int))
                        merged += len(existing) - before
                        self.metrics.set_status(h.address, "nmap", "ok",
                                                f"{tag} found ports SYN missed")
                if merged:
                    print(f"[stack] {tag}: merged {merged} port(s) SYN missed")
                else:
                    print(f"[stack] {tag}: no new ports beyond SYN")
            except Exception as e:  # noqa: BLE001
                print(f"[stack] {tag} error: {e}")
            self.metrics.stop(f"nmap-{tag}")
        self._save_state(state)

    def _save_state(self, state: dict) -> None:
        if self.dry_run:
            return
        import os as _os
        tmp = self.state_file.with_suffix(self.state_file.suffix + ".tmp")
        tmp.write_text(json.dumps(state, indent=2, default=str))
        _os.replace(tmp, self.state_file)

    def _load_state(self) -> dict:
        default = {"phase1_done": False, "deep_done": [], "results": {}, "completed": False}
        if self.state_file.exists():
            try:
                return json.loads(self.state_file.read_text())
            except (ValueError, OSError):
                return dict(default)
        return dict(default)

    def _fresh_start_if_completed(self) -> None:
        """Archive a previously completed run and start clean."""
        if self.dry_run:
            return
        if (self.outdir / ".campaign").exists():
            return
        if not self.state_file.exists():
            return
        try:
            prev = json.loads(self.state_file.read_text())
        except (json.JSONDecodeError, OSError):
            return
        if prev.get("completed"):
            import datetime
            stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            archived = self.outdir.parent / f"{self.outdir.name}_archived_{stamp}"
            self.outdir.rename(archived)
            self.outdir.mkdir(parents=True, exist_ok=True)
            self.runner.outdir = self.outdir
            print(f"[i] previous run was complete, archived to {archived.name}, "
                  f"starting fresh")

    def _recheck_resume_scope(self, state: dict) -> None:
        """On resume, drop saved hosts no longer in scope and warn on scope change."""
        from .limbus import ScopeViolation
        results = state.get("results") or {}
        dropped = []
        if self.guard.has_ip_rules():
            for ip in list(results):
                try:
                    self.guard.check(ip)
                except ScopeViolation:
                    results.pop(ip, None)
                    dropped.append(ip)
                except Exception:  # noqa: BLE001
                    pass
        if dropped:
            state["deep_done"] = [h for h in (state.get("deep_done") or [])
                                  if h not in dropped]
            print(f"[scope] resume: dropped {len(dropped)} saved host(s) now out of "
                  f"scope: {', '.join(dropped[:8])}{'...' if len(dropped) > 8 else ''}")
        import hashlib
        parts = []
        for f in (getattr(self.cfg, "targets_file", ""), getattr(self.cfg, "scope_file", "")):
            try:
                parts.append(Path(f).read_text(errors="replace"))
            except (OSError, TypeError):
                parts.append("")
        tsig = hashlib.sha256("\0".join(parts).encode("utf-8", "replace")).hexdigest()[:16]
        prev = state.get("scope_sig")
        if prev and prev != tsig:
            print("[scope] WARNING: targets/scope changed since the saved run; resuming "
                  "with the CURRENT scope (out-of-scope hosts dropped).")
        state["scope_sig"] = tsig
        if dropped or prev != tsig:
            self._save_state(state)

    def _reconcile_and_augment_web_pool(self, paths: dict, groups: dict) -> None:
        """Honeypot skip + Nessus port reconciliation + evidence-driven web pool.

        1. Flag hosts with > threshold Nessus '?' ports as likely honeypots and
           record them (they're excluded from the Nessus web-evidence + noted).
        2. Reconcile: for non-honeypot hosts, find Nessus-open ports nmap missed
           and directed-rescan them (-sT -Pn -sV -vi7, twice). Never drop a
           Nessus port, keep it flagged if unconfirmed.
        3. Augment the web pool ADD-ONLY: append in-scope web ports reported by
           Nessus + the scope onto WebGet's urls.txt (never rewriting or dropping
           WebGet's validated URLs). Gated on _web_pool_ok, if WebGet produced no
           pool, this returns without touching anything (no back-door fallback).
        """
        from . import conjunction as R
        nessus_hosts = getattr(self, "_nessus_rich", None) or {}

        honeypots = R.honeypot_report(nessus_hosts)
        if honeypots:
            self._honeypot_ips = set(honeypots)
            for ip, n in honeypots.items():
                print(f"[honeypot] {ip}: {n} uncertain (?) ports, likely "
                      f"honeypot/tarpit. Full scan proceeds; tagged in report.")
            (self.outdir / "honeypots.txt").write_text(
                "\n".join(f"{ip}\t{n} uncertain ports" for ip, n in honeypots.items()) + "\n")
        else:
            self._honeypot_ips = set()

        if getattr(self.cfg, "reconcile_nessus_ports", True) and not self.dry_run:
            self._reconcile_missed_ports(nessus_hosts, groups)

        if not getattr(self, "_web_pool_ok", False):
            return
        web_file = paths.get("web_urls") if isinstance(paths, dict) else None
        if not web_file:
            return
        wf = Path(web_file)
        existing = []
        if wf.is_file():
            existing = [l.strip() for l in wf.read_text(errors="replace").splitlines()
                        if l.strip()]
        sources = {"nmap": [], "nessus": [], "scope": []}
        sources["nmap"] = existing
        sources["nessus"] = R.web_entries_from_nessus(nessus_hosts, set())
        pool = R.coagula_web_pool(sources)
        kept = []
        for u in pool:
            from urllib.parse import urlparse as _up
            host = _up(u).hostname or ""
            if not host:
                continue
            try:
                self.guard.check(host)
                kept.append(u)
            except Exception:  # noqa: BLE001
                continue
        existing_set = set(existing)
        added = [u for u in kept if u not in existing_set]
        if added:
            merged = existing + added
            wf.write_text("\n".join(merged) + "\n")
            print(f"[web-pool] evidence-driven augmentation (add-only): "
                  f"+{len(added)} URL(s) from Nessus/scope "
                  f"(total {len(merged)}, WebGet's {len(existing)} preserved)")
        else:
            print(f"[web-pool] no net-new evidence URLs; WebGet's "
                  f"{len(existing)} validated URL(s) unchanged")

    def _reconcile_missed_ports(self, nessus_hosts: dict, groups: dict) -> None:
        """Directed re-probe of Nessus-known ports nmap missed, for non-honeypot
        hosts. Tries twice; never drops a Nessus port."""
        from . import conjunction as R
        import subprocess
        from . import vitals as resources
        nmap_ports_by_ip = self._nmap_confirmed_ports_by_ip()
        for ip, host in (nessus_hosts or {}).items():
            try:
                self.guard.check(ip)
            except ScopeViolation:
                continue
            if ip in getattr(self, "_honeypot_ips", set()):
                continue
            nports = R.nessus_open_ports(host)
            if not nports:
                continue
            missed = R.ports_nmap_missed(nports, nmap_ports_by_ip.get(ip, set()))
            if not missed:
                continue
            print(f"[reconcile] {ip}: Nessus reported {len(missed)} port(s) nmap "
                  f"missed {missed}, directed re-probe (2 tries)")
            confirmed = set()
            for attempt in (1, 2):
                cmd = R.coagula_directed_scan_cmd(
                    ip, missed, self.outdir,
                    version_intensity=getattr(self.cfg, "reconcile_version_intensity", 7))
                with open(self.runner.command_log, "a") as log:
                    log.write(" ".join(cmd) + f"   # reconcile attempt {attempt}\n")
                try:
                    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL,
                                            stderr=subprocess.DEVNULL,
                                            **resources.popen_kwargs())
                    try:
                        proc.wait(timeout=getattr(self.cfg, "reconcile_timeout", 700))
                    finally:
                        if proc.poll() is None:
                            resources.kill_tree(proc)
                    confirmed = self._parse_reconcile_confirmed(ip)
                    if confirmed.issuperset(set(missed)):
                        break
                except Exception as e:  # noqa: BLE001
                    print(f"[reconcile] {ip} attempt {attempt} error: {e}")
            still_unconfirmed = [p for p in missed if p not in confirmed]
            self._nessus_reconciled.setdefault(ip, {})
            for p in missed:
                self._nessus_reconciled[ip][p] = (
                    "nmap-confirmed" if p in confirmed
                    else "Nessus-confirmed, nmap-unverified")
            if still_unconfirmed:
                print(f"[reconcile] {ip}: {len(still_unconfirmed)} port(s) still "
                      f"unconfirmed after 2 tries {still_unconfirmed}, kept, "
                      f"flagged 'Nessus-confirmed, nmap-unverified'")

    def _nmap_confirmed_ports_by_ip(self) -> dict:
        """Map ip -> set(open ports) that nmap confirmed. Results store open ports
        as a CSV string in 'open_ports' (e.g. '80,443'); some entries may also
        carry a 'ports' list. Handle both."""
        out = {}
        try:
            results = getattr(self, "_last_results", None) or {}
            for addr, data in results.items():
                ports = set()
                csv = (data.get("open_ports") or "") if isinstance(data, dict) else ""
                for tok in str(csv).split(","):
                    tok = tok.strip()
                    if tok.isdigit():
                        ports.add(int(tok))
                for p in (data.get("ports") or []) if isinstance(data, dict) else []:
                    try:
                        ports.add(int(p.get("port")))
                    except (TypeError, ValueError, AttributeError):
                        continue
                if ports:
                    out[addr] = ports
        except Exception:  # noqa: BLE001
            pass
        return out

    def _parse_reconcile_confirmed(self, ip: str) -> set:
        """Parse the reconcile_<ip>.xml to see which ports nmap confirmed open."""
        import defusedxml.ElementTree as ET
        safe = ip.replace(":", "_").replace("/", "_")
        xml = self.outdir / f"reconcile_{safe}.xml"
        confirmed = set()
        if not xml.is_file():
            return confirmed
        try:
            root = ET.parse(xml).getroot()
            for port in root.iter("port"):
                state = port.find("state")
                if state is not None and state.get("state") == "open":
                    try:
                        confirmed.add(int(port.get("portid")))
                    except (TypeError, ValueError):
                        continue
        except Exception:  # noqa: BLE001
            pass
        return confirmed

    def _run_full_discovery(self) -> None:
        """Full subdomain discovery in phase 0, BEFORE the web tools, so the
        scanners see discovered subdomains. Runs enum -> takeover -> mutations ->
        FQDN resolution for each correlate domain. Writes audit completion markers
        so the recon engine skips the duplicate. Scope-safe: discovery never
        expands the scan target set (targets.txt is untouched)."""
        from . import scribe as audit
        cfg = self.cfg
        cl = self.runner.command_log
        resolvers = getattr(cfg, "resolvers_file", "") or "resolvers.txt"
        for domain in self.correlate_domains:
            try:
                if getattr(cfg, "run_subdomains", True):
                    from . import subdomains
                    print(f"[discovery] subdomain enum: {domain}")
                    audit.log_action(cl, "subdomains", f"subfinder|shuffledns|dnsx -d {domain}")
                    subdomains.process_domain(domain, self.outdir, cl,
                                              resolvers=resolvers, dry_run=False)
                    audit.mark_complete(self.outdir, "subdomains", domain)

                if getattr(cfg, "run_takeover", True):
                    from . import takeover
                    print(f"[discovery] subdomain takeover: {domain}")
                    audit.log_action(cl, "takeover", f"nuclei -tags takeover (master list) {domain}")
                    takeover.run_takeover(self.outdir, cl,
                                          rate_limit=getattr(cfg, "nuclei_rate_limit", 150),
                                          proxy="", dry_run=False)
                    audit.mark_complete(self.outdir, "takeover", domain)

                if getattr(cfg, "run_submutate", True):
                    from . import submutate
                    print(f"[discovery] subdomain mutations: {domain}")
                    audit.log_action(cl, "submutate", f"mutation resolve {domain}")
                    submutate.process_domain(
                        domain, self.outdir, cl, resolvers=resolvers,
                        max_words=getattr(cfg, "submutate_max_words", 40),
                        max_candidates=getattr(cfg, "submutate_max_candidates", 5000),
                        proxy="", dry_run=False)
                    audit.mark_complete(self.outdir, "submutate", domain)

                if (getattr(cfg, "fqdn_resolve_on_scan_path", False)
                        and getattr(cfg, "run_fqdn_resolve", True)):
                    try:
                        from . import fqdn_resolve as fr
                        print(f"[discovery] FQDN<->IP resolution: {domain}")
                        audit.log_action(cl, "fqdn_resolve", f"2-of-3 confirm pairs {domain}")
                        dnsx_pairs = fr.gather_dnsx_pairs(self.outdir)
                        if dnsx_pairs:
                            nessus_hosts = getattr(self, "_nessus_rich", None)
                            nessus_pairs = fr.gather_nessus_pairs(nessus_hosts) if nessus_hosts else {}
                            fwd = lambda f: _dig_ipv4(f, cl)
                            rev = lambda ip: _dig_reverse(ip, cl)
                            result = fr.resolve_pairs(dnsx_pairs, nessus_pairs, fwd, rev)
                            outp = fr.fix_pairs_json(result, self.outdir)
                            print(f"[fqdn] {domain}: {len(result.confirmed_1to1)} confirmed 1:1, "
                                  f"{len(result.confirmed_multi)} multi, "
                                  f"{len(result.unconfirmed)} unconfirmed -> {outp.name}")
                        audit.mark_complete(self.outdir, "fqdn_resolve", domain)
                    except Exception as e:  # noqa: BLE001
                        print(f"[discovery] fqdn resolution skipped: {e}")
            except Exception as e:  # noqa: BLE001
                print(f"[discovery] {domain}: step failed, {e}")

    def _run_host_validation(self) -> None:
        """Bridge step (webget/reconx): correlate targets.txt + discovered
        subdomains into urls.txt (the webapp-scanner pool) and 403.txt (the
        nomore403 seed). Runs AFTER subdomain discovery, BEFORE the web fuzzers.

        Scope-safe: the tool's own IP spine is targets.txt, so it can never widen
        scope past it. Graceful + resumable: a missing/empty subdomain list warns
        and degrades to IP-only; an existing completion marker skips the re-run.
        On success the emitted urls.txt/403.txt paths are stashed on self for the
        fuzzer + nomore403 wiring to pick up. urls.txt is the SINGLE web pool: if it
        stays None/empty, there is no fallback, run() prints a [STOP] notice and the
        web-fuzz phase is skipped.
        """
        cfg = self.cfg
        if not getattr(cfg, "hostval_enabled", True):
            return
        if self.dry_run:
            return
        from . import scribe as audit
        urls = self.outdir / getattr(cfg, "hostval_urls_file", "urls.txt")
        forb = self.outdir / getattr(cfg, "hostval_403_file", "403.txt")
        if audit.is_complete(self.outdir, "host_validation") and _has_real_targets(urls):
            self._hostval_urls = urls
            if forb.exists():
                self._hostval_403 = forb
            n = sum(1 for l in urls.read_text(errors="replace").splitlines() if l.strip())
            print(f"[host_validation] already complete, reusing {n} URL(s) from "
                  f"{urls.name}")
            return

        sf_files = sorted(self.outdir.glob("subdomains_*.subfinder.txt"))
        combined_subs = None
        if sf_files:
            combined_subs = self.outdir / "hostval_subdomains.txt"
            seen, lines = set(), []
            for p in sf_files:
                try:
                    for ln in p.read_text(errors="replace").splitlines():
                        s = ln.strip()
                        if s and s not in seen:
                            seen.add(s)
                            lines.append(s)
                except OSError:
                    continue
            combined_subs.write_text("\n".join(lines) + ("\n" if lines else ""))
            print(f"[host_validation] {len(lines)} discovered name(s) from "
                  f"{len(sf_files)} subfinder file(s)")
        else:
            print("[host_validation] no subfinder output found; "
                  "correlating targets.txt by IP only (scope unchanged)")

        try:
            from .assay import run_host_validation
            audit.log_action(self.runner.command_log, "host_validation",
                             "correlate targets+subdomains -> urls.txt/403.txt")
            try:
                seed_fqdns = self.guard.exact_hostnames()
            except Exception:  # noqa: BLE001
                seed_fqdns = []
            result = run_host_validation(
                cfg.targets_file, combined_subs, self.outdir,
                resolve=True,
                no_probe=getattr(cfg, "hostval_no_probe", False),
                httpx_bin=getattr(cfg, "httpx_bin", None),
                jobs=getattr(cfg, "hostval_jobs", 5),
                ports=(getattr(cfg, "hostval_ports", "") or None),
                timeout=getattr(cfg, "hostval_timeout", 10),
                seed_fqdns=seed_fqdns,
            )
        except Exception as e:  # noqa: BLE001
            print(f"[host_validation] skipped ({e}); no web pool produced, the "
                  f"web-fuzz phase will be skipped (no fallback pool)")
            return

        if result.get("ok"):
            urls_p = Path(result["urls"])
            forb_p = Path(result["forbidden"])
            self._hostval_urls = urls_p if urls_p.exists() else None
            self._hostval_403 = forb_p if forb_p.exists() else None
            audit.mark_complete(self.outdir, "host_validation")
            nu = (len(urls_p.read_text(errors="replace").splitlines())
                  if self._hostval_urls else 0)
            print(f"[host_validation] complete, urls.txt has {nu} URL(s) "
                  f"for the webapp scanners")
        else:
            print("[host_validation] produced no scan-worthy output; no web pool, "
                  "the web-fuzz phase will be skipped (no fallback pool)")

    def _load_nessus_enrichment(self) -> None:
        """Parse seeded Nessus file(s) into enrichment and write the exploitability summary."""
        self._nessus_rich = {}
        self._force_validate = {}
        if not (self.nessus_files and not self.dry_run):
            return
        from . import nessus_import
        self._nessus_rich = nessus_import.imbibe_multi(self.nessus_files)
        from .concordance import validators_for_host
        for ip, h in self._nessus_rich.items():
            vmap = validators_for_host(h)
            if vmap:
                self._force_validate[ip] = vmap
        if self._force_validate:
            n = sum(len(v) for v in self._force_validate.values())
            print(f"[validate] {n} Nessus finding-port(s) flagged for "
                  f"independent validation (testssl/ssh-audit/nuclei)")
        try:
            exploitable = []
            for ip, h in self._nessus_rich.items():
                for (proto, port), pd in (h.get("ports") or {}).items():
                    if pd.get("exploit_available") or pd.get("metasploit"):
                        ms = "; ".join(pd.get("metasploit") or []) or "-"
                        fw = "; ".join(pd.get("exploit_frameworks") or []) or "-"
                        cves = "; ".join(pd.get("cves") or []) or "-"
                        ease = pd.get("exploit_ease") or "-"
                        cred = "credentialed" if pd.get("credentialed") else "remote"
                        exploitable.append(
                            f"{ip}\t{proto.upper()}/{port}\t{ease}\t"
                            f"frameworks={fw}\tmetasploit={ms}\tCVEs={cves}\t{cred}")
            if exploitable:
                outp = self.outdir / "nessus_exploitable.txt"
                header = ("# Nessus findings with a PUBLIC EXPLOIT available\n"
                          "# IP\tPROTO/PORT\tEASE\tFRAMEWORKS\tMETASPLOIT\tCVEs\tDETECTION\n")
                outp.write_text(header + "\n".join(exploitable) + "\n")
                print(f"[nessus] {len(exploitable)} finding(s) with a public "
                      f"exploit -> {outp.name} (prioritize these)")
        except Exception as e:  # noqa: BLE001
            print(f"[nessus] exploitability summary skipped: {e}")

    def _isolate(self, label: str, fn, *args, **kwargs):
        """Run one phase-0 tool, isolating its failure. Returns fn's result, or None."""
        try:
            return fn(*args, **kwargs)
        except KeyboardInterrupt:
            raise
        except Exception as e:  # noqa: BLE001
            import os as _os
            import traceback as _tb
            print(f"[{label}] ERROR, {type(e).__name__}: {e}. Skipping ONLY this "
                  f"tool and CONTINUING with the rest of the scan (no other tool is "
                  f"affected).")
            detail = f"{type(e).__name__}: {e}\n" + _tb.format_exc()
            if _os.environ.get("NIGREDO_DEBUG"):
                _tb.print_exc()
            try:
                from . import scribe as _audit
                _audit.append_error(self.outdir, label, detail, completed=False)
            except Exception:  # noqa: BLE001
                pass
            try:
                self.metrics.mark_step_error(label, remark=f"{type(e).__name__}: {e}")
            except Exception:  # noqa: BLE001
                pass
            return None

    def _drop_cdn_fronted(self, targets: list[str]) -> list[str]:
        """Hold back hostname targets that resolve entirely outside the IP scope."""
        if self.dry_run or not self.guard.has_ip_rules():
            return targets
        kept: list[str] = []
        dropped: list[tuple[str, list[str]]] = []
        for t in targets:
            if _looks_like_ip(t) or "/" in t:
                kept.append(t)
                continue
            ips = _dig_ipv4(t, self.runner.command_log)
            if ips and not any(self.guard.ip_in_scope(ip) for ip in ips):
                dropped.append((t, ips))
            else:
                kept.append(t)
        for name, ips in dropped:
            print(f"[scope] {name} resolves only to out-of-scope IP(s) "
                  f"{', '.join(ips)} (likely CDN/WAF-fronted); skipping active "
                  f"scan. Scan the origin IP directly, or add it to "
                  f"targets.txt/scope.txt.")
        return kept

    def run(self) -> dict:
        targets = _load_lines(self.cfg.targets_file)

        if not targets:
            try:
                targets = self.guard.scannable_targets()
            except ValueError as e:
                raise ScopeViolation(str(e))
            if targets:
                print(f"[scope] targets.txt empty -> scanning {len(targets)} "
                      f"host(s) expanded from scope.txt")

        if not targets:
            raise ScopeViolation(
                "No targets to scan. targets.txt is empty (or all comments) and "
                "scope.txt has no expandable hosts (only wildcards, or empty). "
                "Add an IP/CIDR/hostname to targets.txt, or a concrete IP/CIDR to scope.txt.")

        from .fornax import require_raw_privilege
        require_raw_privilege(self.runner.nmap, dry_run=self.dry_run)

        self.guard.filter_targets(targets)
        print(f"[scope] {len(targets)} targets validated against allowlist")

        targets = self._drop_cdn_fronted(targets)
        if not targets:
            raise ScopeViolation(
                "Every target resolved to an IP outside the authorized IP scope "
                "(likely all CDN/WAF-fronted). Add the origin IP(s) to "
                "targets.txt or scope.txt, or point targets at the origin "
                "directly.")

        from .ponderance import RunMetrics
        metrics = RunMetrics(self.outdir, dry_run=self.dry_run)
        self.metrics = metrics
        for t in targets:
            metrics.ensure_host(t)

        self._fresh_start_if_completed()

        if self.correlate_domains and not self.dry_run:
            try:
                from . import subdomains as _sub
                target_ips = {t for t in targets if _looks_like_ip(t)}
                print(f"[subdomains] correlating {len(self.correlate_domains)} "
                      f"domain(s) against {len(target_ips)} target IP(s) "
                      f"(scope-safe, no expansion)")
                enrichment, _inv = _sub.run_phase0_correlation(
                    self.correlate_domains, target_ips, self.outdir,
                    self.runner.command_log,
                    resolvers_file=getattr(self.cfg, "resolvers_file", ""),
                    dry_run=self.dry_run)
                self._subdomain_enrichment = enrichment
            except Exception as e:  # noqa: BLE001
                print(f"[subdomains] correlation skipped: {e}")

            if getattr(self.cfg, "discovery_before_scan", True):
                self._run_full_discovery()

        if not self.dry_run:
            self._run_host_validation()

        state = self._load_state()
        self._recheck_resume_scope(state)

        self._load_nessus_enrichment()

        if not state["phase1_done"]:
            from . import nessus_import
            print(f"[scan:sweep] nmap SYN sweep over {len(targets)} hosts")
            self.metrics.start("nmap")
            xml = self.runner.sweep(targets)
            if not self.dry_run:
                hosts = nmap_parser.parse(xml)
                for h in hosts:
                    state["results"][h.address] = {
                        "address": h.address,
                        "hostnames": h.hostnames,
                        "open_ports": h.open_port_spec(),
                        "filtered_count": len(h.filtered_ports),
                    }
                if self._nessus_rich:
                    merged_hosts = merged_ports = 0
                    ness_targets = nessus_import.to_target_dict(self._nessus_rich)
                    for ip, ninfo in ness_targets.items():
                        try:
                            self.guard.check(ip)
                        except ScopeViolation:
                            continue
                        if ip not in state["results"]:
                            state["results"][ip] = {
                                "address": ip, "hostnames": ninfo["hostnames"],
                                "open_ports": "", "filtered_count": 0}
                            merged_hosts += 1
                        existing = set(filter(None,
                            state["results"][ip]["open_ports"].split(",")))
                        before = len(existing)
                        existing.update(filter(None, ninfo["open_ports"].split(",")))
                        if len(existing) > before:
                            merged_ports += len(existing) - before
                        state["results"][ip]["open_ports"] = ",".join(
                            sorted(existing, key=lambda x: int(x) if x.isdigit() else 0))
                        for fq in ninfo["hostnames"]:
                            if fq and fq not in state["results"][ip]["hostnames"]:
                                state["results"][ip]["hostnames"].append(fq)
                    print(f"[nessus] merged {merged_hosts} new host(s) and "
                          f"{merged_ports} new port(s) into the target list")
                for t in targets:
                    if not _looks_like_ip(t) and "/" in t:
                        continue
                    info = state["results"].get(t)
                    if info is None and not _looks_like_ip(t):
                        tl = t.lower()
                        for _i in state["results"].values():
                            if tl in [h.lower() for h in _i.get("hostnames", [])]:
                                info = _i
                                break
                    if info is None or not info.get("open_ports"):
                        self.metrics.mark_dead_on_arrival(t)
                    else:
                        self.metrics.set_status(t, "nmap", "ok",
                                                f"{info.get('open_ports','')}")
            self.metrics.stop("nmap")
            state["phase1_done"] = True
            self._save_state(state)

            if not self.dry_run:
                self._run_stacked_scans(targets, state)

        if getattr(self.cfg, "run_shodan", True):
            try:
                from . import shodan_tool
                self.metrics.start("shodan")
                ip_targets = [t for t in targets if shodan_tool._looks_like_ip(t)]
                self._shodan_hosts = shodan_tool.enrich(
                    ip_targets, self.outdir, self.runner.command_log,
                    use_host_lookup=getattr(self.cfg, "shodan_use_host_lookup", False),
                    api_key=getattr(self.cfg, "shodan_api_key", ""),
                    host_lookup_cap=getattr(self.cfg, "shodan_host_lookup_cap", 50),
                    ledger=self.ledger, dry_run=self.dry_run)
                self.metrics.stop("shodan")
                if getattr(self.cfg, "shodan_ondemand_scan", False):
                    api_key = getattr(self.cfg, "shodan_api_key", "")
                    if api_key and ip_targets:
                        try:
                            shodan_tool.submit_ondemand_scan(
                                ip_targets, api_key, self.outdir,
                                self.runner.command_log)
                        except Exception as e:  # noqa: BLE001
                            print(f"[shodan] on-demand scan submit skipped: {e}")
            except Exception as e:  # noqa: BLE001
                print(f"[shodan] enrichment skipped: {e}")

        for addr, info in state["results"].items():
            if addr in state["deep_done"]:
                continue
            port_spec = info.get("open_ports", "")
            if not port_spec:
                if self.cfg.treat_no_open_as_dead:
                    print(f"[scan:deep] {addr}: no open ports, skipping")
                    state["deep_done"].append(addr)
                    self._save_state(state)
                    continue
            else:
                print(f"[scan:deep] {addr}: deep scan on {port_spec}")
                xml = self.runner.deep(addr, port_spec)
                if not self.dry_run:
                    deep_hosts = nmap_parser.parse(xml)
                    if deep_hosts:
                        info["services"] = [
                            {
                                "port": p.portid,
                                "protocol": p.protocol,
                                "service": p.service,
                                "product": p.product,
                                "version": p.version,
                                "extrainfo": p.extrainfo,
                                "ostype": p.ostype,
                                "cpe": p.cpe,
                                "tunnel": p.tunnel,
                                "method": p.method,
                                "conf": p.conf,
                                "hostname": p.hostname,
                                "devicetype": p.devicetype,
                                "scripts": p.scripts,
                            }
                            for p in deep_hosts[0].open_ports
                        ]
                        info["os_matches"] = deep_hosts[0].os_matches
                        info["os_accuracy"] = deep_hosts[0].os_accuracy
                        info["os_classes"] = [
                            {
                                "vendor": oc.vendor,
                                "osfamily": oc.osfamily,
                                "osgen": oc.osgen,
                                "type": oc.type,
                                "accuracy": oc.accuracy,
                            }
                            for oc in deep_hosts[0].os_classes
                        ]
                        info["distance"] = deep_hosts[0].distance
                        info["uptime_seconds"] = deep_hosts[0].uptime_seconds

            if (self.cfg.ack_phase_enabled
                    and info.get("filtered_count", 0) >= self.cfg.ack_filtered_threshold
                    and port_spec):
                print(f"[scan:ack] {addr}: ACK firewall fingerprint")
                self.runner.ack(addr, port_spec)

            state["deep_done"].append(addr)
            self._save_state(state)

        endpoints = classifier.assay_results(state["results"])
        groups = classifier.group_by_class(endpoints)
        self._last_results = state["results"]
        print(f"[classify] web={len(groups['web'])} tls={len(groups['tls'])} "
              f"auth_surface={len(groups['auth_surface'])} other={len(groups['other'])}")

        web_probes = []
        seen = set()
        for ep in groups["web"]:
            key = (ep.host, ep.port)
            if key in seen:
                continue
            seen.add(key)
            pr = probe_endpoint(ep.host, ep.port,
                                timeout=self.cfg.probe_connect_timeout,
                                max_time=self.cfg.probe_max_time,
                                command_log=self.runner.command_log,
                                dry_run=self.dry_run,
                                proxy=self._fwd_proxy(),
                                follow_same_host=self._follow_same_host())
            web_probes.append(pr)
            if not self.dry_run:
                if pr.is_redirect:
                    dest = pr.redirect_location or "(no Location header)"
                    loc = dest.strip().lower()
                    upgrade = (pr.scheme == "http" and loc.startswith("https")
                               and pr.host.lower() in loc)
                    note = ("origin skipped, https form scanned" if upgrade
                            else "origin scanned, destination NOT followed")
                    print(f"[probe] {ep.host}:{ep.port} -> {pr.scheme} {pr.status} "
                          f"REDIRECT -> {dest}  ({note})")
                else:
                    tag = pr.status if pr.status is not None else pr.error
                    print(f"[probe] {ep.host}:{ep.port} -> {pr.scheme or '-'} {tag}")

        if self._subdomain_enrichment and not self.dry_run:
            target_ip_set = {t for t in targets if _looks_like_ip(t)}
            ip_ports: dict[str, list[int]] = {}
            for pr in list(web_probes):
                ip_ports.setdefault(pr.host, []).append(pr.port)
            added = 0
            scanned_tuples: set = set()
            for ip, hostnames in self._subdomain_enrichment.items():
                ports = ip_ports.get(ip, [])
                if not ports:
                    continue
                for fqdn in hostnames:
                    resolved = _dig_ipv4(fqdn, self.runner.command_log)
                    if not any(rip in target_ip_set for rip in resolved):
                        print(f"[dual] {fqdn} -> {resolved or 'no A'} not in target "
                              f"scope, NOT scanned (recorded only)")
                        continue
                    for port in ports:
                        tup = (fqdn.lower(), ip, port)
                        if tup in scanned_tuples:
                            print(f"[dual] = {fqdn}:{port} on {ip} already queued, "
                                  f"skipping duplicate (anti-overload)")
                            continue
                        scanned_tuples.add(tup)
                        pr = probe_endpoint(fqdn, port,
                                            timeout=self.cfg.probe_connect_timeout,
                                            max_time=self.cfg.probe_max_time,
                                            command_log=self.runner.command_log,
                                            dry_run=self.dry_run,
                                            proxy=self._fwd_proxy(),
                                            follow_same_host=self._follow_same_host())
                        if pr.scheme and pr.status is not None and (
                                not pr.is_redirect or pr.same_host_redirect):
                            web_probes.append(pr)
                            added += 1
                            print(f"[dual] + {fqdn}:{port} -> {pr.scheme} "
                                  f"{pr.status} (in-scope FQDN, added)")
            if added:
                print(f"[dual] added {added} in-scope FQDN endpoint(s) alongside "
                      f"their IP forms")

        tool_dir = self.outdir / "targets"
        paths = emit_target_files(tool_dir, web_probes, groups,
                                  recon_domains=self.recon_domains_ref)
        if self.dry_run:
            self._web_pool_ok = _has_real_targets(paths.get("web_urls"))
        else:
            hv_urls = getattr(self, "_hostval_urls", None)
            if not (hv_urls and Path(hv_urls).is_file()):
                _cand = self.outdir / getattr(self.cfg, "hostval_urls_file", "urls.txt")
                hv_urls = _cand if _cand.is_file() else None
            self._web_pool_ok = bool(hv_urls and _has_real_targets(hv_urls))
            if self._web_pool_ok:
                paths["web_urls"] = Path(hv_urls)
                n_hv = len([u for u in Path(hv_urls).read_text(errors="replace").splitlines()
                            if u.strip()])
                print(f"[host_validation] web pool = {Path(hv_urls).name} "
                      f"({n_hv} validated URL(s))")
            else:
                where = Path(hv_urls) if hv_urls else (
                    self.outdir / getattr(self.cfg, "hostval_urls_file", "urls.txt"))
                paths["web_urls"] = where
                print("\n" + "!" * 64)
                print("  [STOP] WebGet produced no web targets, urls.txt is empty/missing.")
                print(f"         looked for: {where}")
                print("         The web-fuzz tools (nuclei / ffuf / feroxbuster / testssl /")
                print("         sns / nomore403 / burp list) have NO pool and are SKIPPED.")
                print("         This is NOT a silent skip: host validation found nothing to")
                print("         hand them, and there is no fallback pool by design.")
                print("         Check: does targets.txt have live web hosts? did host")
                print("         validation (httpx/dnsx) run and emit urls.txt? Run it solo")
                print("         to confirm, then re-run.")
                print("!" * 64 + "\n")
        print(f"[emit] target files written to {tool_dir}")

        try:
            self._reconcile_and_augment_web_pool(paths, groups)
        except Exception as e:  # noqa: BLE001
            print(f"[reconcile] skipped (non-fatal): {e}")

        self._web_probes = web_probes
        if getattr(self, "_web_pool_ok", False):
            _u = Path(paths["web_urls"])
            self._live_urls = [ln.strip() for ln in
                               _u.read_text(errors="replace").splitlines()
                               if ln.strip()] if _u.is_file() else []
        else:
            self._live_urls = []
        if self._live_urls:
            client = (self.correlate_domains[0] if self.correlate_domains
                      else self.cfg.engagement_name or "engagement")
            safe = client.replace("/", "_")
            live_file = self.outdir / f"{safe}_live_urls.txt"
            live_file.write_text("\n".join(self._live_urls) + "\n")
            print(f"[burp] {len(self._live_urls)} live URL(s) -> {live_file} "
                  f"(paste into a proxy-enabled browser for Burp)")

        verified_tls: set[str] = set()
        if not self.dry_run:
            from .sonde import verify_tls
            for pr in web_probes:
                if pr.scheme == "https":
                    verified_tls.add(f"{pr.host}:{pr.port}")

            already = {(p.host, p.port) for p in web_probes if p.scheme == "https"}
            checked: set[tuple] = set(already)

            for ep in groups.get("tls", []):
                if (ep.host, ep.port) in checked:
                    continue
                checked.add((ep.host, ep.port))
                if verify_tls(ep.host, ep.port,
                              timeout=self.cfg.probe_connect_timeout):
                    verified_tls.add(f"{ep.host}:{ep.port}")
                else:
                    print(f"[tls-verify] {ep.host}:{ep.port} -> no TLS handshake, "
                          f"excluded from testssl")

            for addr, info in state["results"].items():
                for svc in info.get("services", []):
                    try:
                        port = int(svc.get("port", 0))
                    except (TypeError, ValueError):
                        continue
                    if not port or (addr, port) in checked:
                        continue
                    checked.add((addr, port))
                    if verify_tls(addr, port,
                                  timeout=self.cfg.probe_connect_timeout):
                        verified_tls.add(f"{addr}:{port}")
                        print(f"[tls-verify] {addr}:{port} -> TLS found on "
                              f"unflagged port, added to testssl")

            forced = 0
            for ip, vmap in self._force_validate.items():
                for (proto, port), tools in vmap.items():
                    if "testssl" in tools and f"{ip}:{port}" not in verified_tls:
                        verified_tls.add(f"{ip}:{port}")
                        forced += 1
                        print(f"[validate] {ip}:{port} forced into testssl "
                              f"(Nessus TLS finding to validate)")
            if forced:
                print(f"[validate] {forced} Nessus-flagged TLS port(s) forced "
                      f"into testssl for cross-validation")

            tls_file = paths["tls_endpoints"]
            verified_sorted = sorted(verified_tls)
            Path(tls_file).write_text("\n".join(verified_sorted)
                                      + ("\n" if verified_sorted else ""))
            print(f"[tls-verify] {len(verified_sorted)} verified TLS endpoint(s) "
                  f"-> testssl")

        redirecting = [p for p in web_probes if p.is_redirect]
        if redirecting:
            def _same_host_upgrade(p):
                loc = (p.redirect_location or "").strip().lower()
                return (p.scheme == "http" and loc.startswith("https")
                        and (p.host.lower() in loc))
            scanned_origins = [p for p in redirecting if not _same_host_upgrade(p)]
            skipped_upgrades = [p for p in redirecting if _same_host_upgrade(p)]

            print("\n[!] Redirect handling (destinations are NEVER scanned):")
            if scanned_origins:
                print("    In-scope origins that redirect off-site (e.g. SSO), the")
                print("    ORIGIN host is still scanned; the destination is not:")
                for p in scanned_origins:
                    dest = p.redirect_location or "(no Location header)"
                    print(f"      SCAN {p.url}  [{p.status}]  -x->  {dest}")
            if skipped_upgrades:
                print("    Same-host http->https upgrades, http origin skipped")
                print("    (the https form is already scanned):")
                for p in skipped_upgrades:
                    dest = p.redirect_location or "(no Location header)"
                    print(f"      skip {p.url}  [{p.status}]  ->  {dest}")
            print(f"\n    Full redirect log: {paths['redirects']}\n")

        for pr in web_probes:
            host_info = state["results"].get(pr.host)
            if not host_info:
                continue
            for svc in host_info.get("services", []):
                if int(svc.get("port", -1)) == int(pr.port):
                    if pr.scheme and not pr.is_redirect:
                        svc["resolved_url"] = pr.url
                    svc["http_status"] = pr.status
                    if pr.is_redirect:
                        svc["redirect_to"] = pr.redirect_location

        results_path = self.outdir / "results.json"
        if self._subdomain_enrichment:
            for addr, hostnames in self._subdomain_enrichment.items():
                if addr in state["results"]:
                    state["results"][addr]["hostnames"] = hostnames

        if not self.dry_run:
            _tmp = results_path.with_name(results_path.name + ".tmp")
            _tmp.write_text(json.dumps(state["results"], indent=2, default=str))
            _tmp.replace(results_path)   # atomic: no truncated results.json on a kill
            print(f"[done] recon results written to {results_path}")

        tc = self.tool_config

        def _hosts_in(target_file):
            """host-forms referenced in a target file (host or host:port or URL)."""
            from urllib.parse import urlparse
            out = set()
            try:
                for ln in Path(target_file).read_text(errors="replace").splitlines():
                    ln = ln.strip()
                    if not ln:
                        continue
                    if "://" in ln:
                        h = urlparse(ln).hostname or ln
                    else:
                        h = ln.split(":")[0]
                    out.add(h)
            except OSError:
                pass
            return out

        def _mark(step, hosts, status="scanned"):
            for h in hosts:
                self.metrics.ensure_host(h)
                self.metrics.set_status(h, step, status)

        from . import prospect as _wd

        if getattr(tc, "httpx_enabled", True):
            self.metrics.start("httpx")
            self._httpx_out = self._isolate(
                "httpx", _wd.run_httpx, paths["web_urls"], self.outdir,
                self.runner.command_log, proxy="", dry_run=self.dry_run)
            self.metrics.stop("httpx")

        katana_out = None
        if getattr(tc, "katana_enabled", True):
            self.metrics.start("katana")
            katana_out = self._isolate(
                "katana", _wd.run_katana, paths["web_urls"], self.outdir,
                self.runner.command_log, proxy="",
                depth=getattr(tc, "katana_depth", 2), dry_run=self.dry_run)
            self.metrics.stop("katana")

        gau_out = None
        if getattr(tc, "gau_enabled", True):
            self.metrics.start("gau")
            gau_domains = sorted(self.recon_domains_ref)
            if gau_domains:
                print(f"[gau] mining archives for {len(gau_domains)} recon "
                      f"domain(s): {', '.join(gau_domains)}")
                gau_out = self._isolate(
                    "gau", _wd.run_gau, gau_domains, self.outdir,
                    self.runner.command_log, proxy="",
                    extra=getattr(tc, "gau_extra", None), dry_run=self.dry_run)
            else:
                print("[gau] no recon domain to mine, skipping "
                      "(gau runs against the client domain entered at startup, "
                      "never targets.txt)")
            self.metrics.stop("gau")

        takeover_pool = self._takeover_targets()
        nuclei_full_pool = paths["web_urls"]
        if takeover_pool is None and not self.dry_run and (katana_out or gau_out):
            try:
                live_set = None
                if getattr(tc, "httpx_enabled", True):
                    disc = []
                    for f in (katana_out, gau_out):
                        if f and Path(f).is_file():
                            disc += [l.strip() for l in
                                     Path(f).read_text(errors="replace").splitlines()
                                     if l.strip()]
                    if disc:
                        disc_file = self.outdir / "discovered_urls_raw.txt"
                        disc_file.write_text("\n".join(disc) + "\n")
                        live_set = _wd.run_httpx_liveness(
                            disc_file, self.outdir, self.runner.command_log,
                            proxy="", retries=getattr(tc, "httpx_retries", 3),
                            dry_run=self.dry_run)
                nuclei_full_pool = _wd.coagula_url_pool(
                    paths["web_urls"], katana_out=katana_out, gau_out=gau_out,
                    live_urls=live_set)
            except Exception as e:  # noqa: BLE001
                print(f"[web-pool] discovered-URL merge failed ({e}); nuclei's "
                      f"takeover fallback uses urls.txt. Continuing.")
                nuclei_full_pool = paths["web_urls"]

        self.metrics.start("nuclei")

        if takeover_pool is None:
            takeover_pool = _wd.resolution_filter(nuclei_full_pool,
                                                  self.runner.command_log)
        _mark("nuclei-takeover", _hosts_in(takeover_pool))
        self._isolate("nuclei-takeover", run_nuclei, tc, takeover_pool, self.outdir,
                      self.runner.command_log, assume_yes=self.assume_yes,
                      dry_run=self.dry_run, takeover_only=True,
                      out_prefix="takeover_urlpool")

        in_scope_pool = self._scan_pool(paths["web_urls"])
        if in_scope_pool is not None:
            _mark("nuclei", _hosts_in(in_scope_pool))
            self._isolate("nuclei", run_nuclei, tc, in_scope_pool, self.outdir,
                          self.runner.command_log, assume_yes=self.assume_yes,
                          dry_run=self.dry_run, takeover_only=False,
                          out_prefix="nuclei")
        else:
            print(f"[skip] nuclei (full pass): web pool is empty "
                  f"(seed={Path(paths['web_urls']).name}), WebGet produced no "
                  f"targets; see the [STOP] banner above")
        self.metrics.stop("nuclei")

        # Insertion A (opt-in cross-signal candidate layer, default OFF): mine the
        # katana/gau crawl and FunnelWeb JS endpoints into per-host observed-path
        # and parameter lists BEFORE ffuf, so both ffuf and feroxbuster can use the
        # 'mined' pass. A no-op that leaves the pipeline byte-identical unless the
        # master switch candidate_gen_enabled is set. Isolated like every
        # neighboring stage so a mining fault can never abort the scan.
        if getattr(tc, "candidate_gen_enabled", False):
            # W1: guard the import itself - an import error here must skip the layer,
            # never abort the scan right before ffuf.
            try:
                from . import germination as candidate_gen
            except Exception:  # noqa: BLE001
                candidate_gen = None
            if candidate_gen is not None:
                self._isolate("candidate-mining", candidate_gen.run_crawl_mining,
                              tc, self.outdir, Path(paths["web_urls"]),
                              katana_out, gau_out,
                              base_domains=sorted(self.recon_domains_ref),
                              scope=self.guard, dry_run=self.dry_run)

        from .ffuf_tool import run_ffuf
        web_pool = Path(paths["web_urls"])
        self.metrics.start("ffuf")
        _mark("ffuf", _hosts_in(web_pool))
        ffuf_hits = self._isolate("ffuf", run_ffuf, tc, web_pool, self.outdir,
                                  self.runner.command_log,
                                  assume_yes=self.assume_yes, dry_run=self.dry_run)
        self.metrics.stop("ffuf")

        # Insertion B (opt-in cross-signal candidate layer, default OFF): live-hit
        # feedback. After ffuf and BEFORE feroxbuster, validate each ffuf hit with a
        # scope-bounded, budget-capped soft-404 probe (gate FIRST: a hit matching its
        # base's wildcard fingerprint is dropped and seeds nothing), mine survivor
        # tokens, predict siblings, re-rank, and REWRITE crawl_paths_<host>.txt so the
        # feroxbuster 'mined' pass feeds the hit-conditioned words. Isolated like every
        # neighboring stage so a fault can never abort the scan; a no-op leaving the run
        # byte-identical unless the master switch candidate_gen_enabled is set, and
        # never issuing a live request in a dry run.
        if getattr(tc, "candidate_gen_enabled", False):
            # W1: isolate the WHOLE stage (probe build + import included), so a fault
            # in _build_live_probe or the candidate_gen import can never abort the scan
            # (the earlier wiring isolated only the miner, leaving the setup unguarded).
            # isolate=None: the stage already runs inside this _isolate. R8: the
            # returned summary is captured, not silently discarded.
            fb_summary = self._isolate(
                "candidate-feedback", run_feedback_stage,
                tc, self.outdir, web_pool, ffuf_hits,
                base_domains=sorted(self.recon_domains_ref), scope=self.guard,
                isolate=None, dry_run=self.dry_run,
                proxy=getattr(tc, "forward_proxy", "") or "")
            self._candidate_feedback_summary = fb_summary

        ferox_input = web_pool
        if (getattr(tc, "ffuf_feed_feroxbuster", True) and ffuf_hits
                and Path(ffuf_hits).exists() and Path(ffuf_hits).stat().st_size > 0):
            roots = [u.strip() for u in
                     Path(web_pool).read_text(errors="replace").splitlines() if u.strip()]
            dirs = [u.strip() for u in
                    Path(ffuf_hits).read_text(errors="replace").splitlines() if u.strip()]
            seen, merged = set(), []
            for u in roots + dirs:
                if u not in seen:
                    seen.add(u)
                    merged.append(u)
            combined = self.outdir / "feroxbuster_targets.txt"
            combined.write_text("\n".join(merged) + "\n")
            ferox_input = combined
            print(f"[feroxbuster] scanning {len(roots)} root(s) + "
                  f"{len(dirs)} ffuf directory hit(s) = {len(merged)} target(s)")
        self.metrics.start("feroxbuster")
        _mark("feroxbuster", _hosts_in(ferox_input))
        self._isolate("feroxbuster", run_feroxbuster, tc, ferox_input, self.outdir,
                      self.runner.command_log, assume_yes=self.assume_yes,
                      dry_run=self.dry_run)
        self.metrics.stop("feroxbuster")

        if getattr(tc, "nomore403_enabled", True):
            self.metrics.start("nomore403")
            from .nomore403_tool import run_nomore403
            hv_403 = getattr(self, "_hostval_403", None)
            hv_403 = str(hv_403) if (hv_403 and Path(hv_403).is_file()) else None
            self._isolate(
                "nomore403", run_nomore403,
                self.outdir, self.runner.command_log,
                script=getattr(tc, "nomore403_script", "nomore403"),
                proxy=getattr(tc, "forward_proxy", "") or "",
                payloads_dir=getattr(tc, "nomore403_payloads_dir", ""),
                safe_mode=getattr(tc, "nomore403_safe_mode", True),
                dry_run=self.dry_run,
                extra_403_file=hv_403,
                reprobe=getattr(tc, "reprobe_403", True))
            self.metrics.stop("nomore403")

        tls_input = self._testssl_input(paths["tls_endpoints"],
                                        paths.get("web_urls")) or paths["tls_endpoints"]
        self.metrics.start("testssl")
        _mark("testssl", _hosts_in(tls_input))
        self._isolate("testssl", run_testssl, tc, tls_input, self.outdir,
                      self.runner.command_log, assume_yes=self.assume_yes,
                      dry_run=self.dry_run)
        self.metrics.stop("testssl")

        try:
            sns_urls = [u for u in Path(paths["web_urls"]).read_text(errors="replace").splitlines()
                        if u.strip()]
        except OSError:
            sns_urls = []
        self.metrics.start("sns")
        from urllib.parse import urlparse as _up
        _mark("sns", {(_up(u).hostname or u) for u in sns_urls})
        self._isolate("sns", run_sns, tc, sns_urls, self.outdir,
                      self.runner.command_log, assume_yes=self.assume_yes,
                      dry_run=self.dry_run)
        self.metrics.stop("sns")

        ssh_endpoints = []
        for addr, info in state["results"].items():
            for svc in info.get("services", []):
                if (svc.get("service", "").lower() == "ssh"
                        or int(svc.get("port", 0)) == 22):
                    ssh_endpoints.append((addr, int(svc.get("port", 22))))
        for _ip, _h in (getattr(self, "_nessus_rich", None) or {}).items():
            for (_proto, _port), _pd in (_h.get("ports", {}) or {}).items():
                _svc = str(_pd.get("service", "")).lower()
                if int(_port) == 22 or "ssh" in _svc:
                    try:
                        self.guard.check(_ip)
                    except Exception:  # noqa: BLE001
                        continue
                    _ep = (_ip, int(_port))
                    if _ep not in ssh_endpoints:
                        ssh_endpoints.append(_ep)
        self.metrics.start("sshaudit")
        _mark("sshaudit", {h for h, _ in ssh_endpoints})
        self._isolate("sshaudit", run_sshaudit, tc, ssh_endpoints, self.outdir,
                      self.runner.command_log, assume_yes=self.assume_yes,
                      dry_run=self.dry_run)
        self.metrics.stop("sshaudit")

        if getattr(tc, "apispec_enabled", True):
            self.metrics.start("apispec")
            from .apispec_tool import run_apispec
            as_pool = self._scan_pool(paths["web_urls"])
            if as_pool is not None:
                _mark("apispec", _hosts_in(as_pool))
                self._isolate("apispec", run_apispec, tc, as_pool, self.outdir,
                              self.runner.command_log, assume_yes=self.assume_yes,
                              dry_run=self.dry_run)
            else:
                print("[skip] apispec: web pool is empty (no in-scope origins)")
            self.metrics.stop("apispec")

        if getattr(tc, "graphql_enabled", True):
            self.metrics.start("graphql")
            from .graphql_tool import run_graphql
            gq_pool = self._scan_pool(paths["web_urls"])
            if gq_pool is not None:
                _mark("graphql", _hosts_in(gq_pool))
                self._isolate("graphql", run_graphql, tc, gq_pool, self.outdir,
                              self.runner.command_log, assume_yes=self.assume_yes,
                              dry_run=self.dry_run)
            else:
                print("[skip] graphql: web pool is empty (no in-scope origins)")
            self.metrics.stop("graphql")

        if getattr(tc, "apiroute_enabled", True):
            self.metrics.start("apiroute")
            from .apiroute_tool import run_apiroute
            ar_pool = self._scan_pool(paths["web_urls"])
            if ar_pool is not None:
                _mark("apiroute", _hosts_in(ar_pool))
                self._isolate("apiroute", run_apiroute, tc, ar_pool, self.outdir,
                              self.runner.command_log, assume_yes=self.assume_yes,
                              dry_run=self.dry_run)
            else:
                print("[skip] apiroute: web pool is empty (no in-scope origins)")
            self.metrics.stop("apiroute")

        if getattr(tc, "vhostfinder_enabled", True):
            self.metrics.start("vhostfinder")
            from .vhostfinder_tool import run_vhostfinder
            vf_pool = self._scan_pool(paths["web_urls"])
            if vf_pool is not None:
                _mark("vhostfinder", _hosts_in(vf_pool))
                self._isolate("vhostfinder", run_vhostfinder, tc, vf_pool, self.outdir,
                              self.runner.command_log, assume_yes=self.assume_yes,
                              dry_run=self.dry_run)
            else:
                print("[skip] vhostfinder: web pool is empty (no in-scope endpoints)")
            self.metrics.stop("vhostfinder")

        if getattr(tc, "favicon_enabled", True):
            self.metrics.start("favicon")
            from .favicon_tool import run_favicon
            fav_pool = self._scan_pool(paths["web_urls"])
            if fav_pool is not None:
                _mark("favicon", _hosts_in(fav_pool))
                self._isolate("favicon", run_favicon, tc, fav_pool, self.outdir,
                              self.runner.command_log, assume_yes=self.assume_yes,
                              dry_run=self.dry_run)
            else:
                print("[skip] favicon: web pool is empty (no in-scope origins)")
            self.metrics.stop("favicon")

        if getattr(tc, "nuclei_network_enabled", True):
            self.metrics.start("nuclei_network")
            from .separation import assay_results, group_by_class
            from .nuclei_network_tool import run_nuclei_network
            groups = group_by_class(assay_results(state["results"]))
            auth_eps = []
            for ep in groups.get("auth_surface", []):
                try:
                    self.guard.check(ep.host)          # scope-gate (active)
                except Exception:  # noqa: BLE001
                    continue
                auth_eps.append((ep.host, ep.port, ep.service))
            _mark("nuclei_network", {h for h, _, _ in auth_eps})
            self._isolate("nuclei_network", run_nuclei_network, tc, auth_eps,
                          self.outdir, self.runner.command_log,
                          assume_yes=self.assume_yes, dry_run=self.dry_run)
            self.metrics.stop("nuclei_network")

        if getattr(tc, "apiproto_enabled", True):
            self.metrics.start("apiproto")
            from .apiproto_tool import run_apiproto, fix_grpc_suspects
            ap_pool = self._scan_pool(paths["web_urls"])
            if ap_pool is not None:
                _mark("apiproto", _hosts_in(ap_pool))
                self._isolate("apiproto", run_apiproto, tc, ap_pool, self.outdir,
                              self.runner.command_log, assume_yes=self.assume_yes,
                              dry_run=self.dry_run)
            else:
                print("[skip] apiproto: web pool is empty (SOAP/OData/JSON-RPC skipped)")
            if not self.dry_run:
                self._isolate("apiproto-grpc", fix_grpc_suspects,
                              state["results"], self.outdir)
            self.metrics.stop("apiproto")

        self.metrics.mark_phase0_complete()

        if not self.dry_run:
            try:
                from openpyxl import Workbook
                from .distillation import (add_scan_summary_sheet,
                                           add_hosts_by_port_sheet,
                                           add_feroxbuster_sheet, add_sshaudit_sheet,
                                           add_feroxbuster_403_hotspots_sheet,
                                           add_nomore403_sheet,
                                           add_httpx_sheet, add_waf_cdn_sheet,
                                           add_katana_sheet,
                                           add_gau_sheet, add_web_hosts_glance_sheet,
                                           add_takeover_sheet, add_shodan_sheet,
                                           add_subdomain_inventory_sheet,
                                           add_live_urls_sheet,
                                           add_nessus_vs_nmap_sheet,
                                           add_severity_matrix_sheet,
                                           add_apiroute_sheet,
                                           add_vhostfinder_sheet,
                                           add_favicon_sheet,
                                           add_apispec_sheet,
                                           add_graphql_sheet,
                                           add_nuclei_network_sheet,
                                           add_apiproto_sheet,
                                           add_grpc_sheet)
                from .ponderance import add_metrics_sheet
                wb = Workbook()
                wb.remove(wb.active)
                add_scan_summary_sheet(wb, self.outdir)
                add_hosts_by_port_sheet(wb, self.outdir)
                add_nessus_vs_nmap_sheet(wb, state.get("results", {}),
                                         getattr(self, "_nessus_rich", {}),
                                         nessus_used=bool(self.nessus_files))
                add_severity_matrix_sheet(wb, getattr(self, "_nessus_rich", {}))
                add_live_urls_sheet(wb, self._live_urls)
                add_feroxbuster_sheet(wb, self.outdir)
                add_feroxbuster_403_hotspots_sheet(wb, self.outdir)
                add_nomore403_sheet(wb, self.outdir)
                add_web_hosts_glance_sheet(wb, getattr(self, "_web_probes", None), self.outdir)
                add_takeover_sheet(wb, self.outdir)
                add_shodan_sheet(wb, self.outdir)
                add_httpx_sheet(wb, self.outdir)
                add_waf_cdn_sheet(wb, self.outdir)
                add_katana_sheet(wb, self.outdir)
                add_gau_sheet(wb, self.outdir)
                add_sshaudit_sheet(wb, self.outdir)
                add_apispec_sheet(wb, self.outdir)
                add_graphql_sheet(wb, self.outdir)
                add_nuclei_network_sheet(wb, self.outdir)
                add_apiproto_sheet(wb, self.outdir)
                add_grpc_sheet(wb, self.outdir)
                add_apiroute_sheet(wb, self.outdir)
                add_vhostfinder_sheet(wb, self.outdir)
                add_favicon_sheet(wb, self.outdir)
                add_subdomain_inventory_sheet(wb, self.outdir)
                add_metrics_sheet(wb, self.metrics)
                try:
                    import time as _t
                    from . import illumination as _S
                    _S.apply_tab_colors(wb)
                    _S.coagula_cover_sheet(
                        wb, client=self.outdir.name,
                        ran_at=_t.strftime("%Y-%m-%d %H:%M"),
                        title_line="NIGREDO  ·  SCAN SUMMARY",
                        subtitle="phase-0 scan triage",
                        headline=[("Scan rows", ["Scan Summary"]),
                                  ("Targets", ["External Attack Surface"]),
                                  ("Hosts by port", ["Hosts by Port"]),
                                  ("Live URLs", ["Live URLs (Burp)"]),
                                  ("Subdomains", ["Subdomain Inventory"])],
                        header_rows=1)
                except Exception as _e:  # noqa: BLE001
                    print(f"[scan summary] cover/colour polish skipped: {_e}")
                summary_path = self.outdir / "scan_summary.xlsx"
                wb.save(summary_path)
                print(f"[done] scan summary written to {summary_path}")
            except Exception as e:
                print(f"[!] scan summary build failed: {e}")

        if not self.dry_run:
            state["completed"] = True
            self._save_state(state)
            try:
                from .colophon import fix_run_summary
                fix_run_summary(self.outdir)
            except Exception:  # noqa: BLE001
                pass

        return state["results"]
