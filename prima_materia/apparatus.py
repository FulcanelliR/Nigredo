"""Tool routing: emit per-tool target files and run each tool behind a gate."""
from __future__ import annotations

import subprocess
import shutil
import json
from dataclasses import dataclass, field
from pathlib import Path

from .separation import ClassifiedEndpoint
from .sonde import ProbeResult, strip_default_port as _strip_default_port

def _file_has_real_targets(path) -> bool:
    """True if `path` exists and holds at least one non-blank, non-comment line."""
    try:
        p = Path(path)
        if not p.is_file():
            return False
        for raw in p.read_text(errors="replace").splitlines():
            s = raw.strip()
            if s and not s.startswith("#"):
                return True
        return False
    except OSError:
        return False

_SECLISTS_BASES = (
    "/usr/share/seclists",
    "/usr/share/wordlists/seclists",
    "/usr/share/wordlists/SecLists",
    "/opt/seclists",
    "/opt/SecLists",
    str(Path.home() / ".local/share/seclists"),
    str(Path.home() / "seclists"),
    str(Path.home() / "SecLists"),
)

def find_seclists_base() -> str | None:
    """Return the SecLists install root if found, else None."""
    for base in _SECLISTS_BASES:
        if (Path(base) / "Discovery" / "Web-Content").is_dir():
            return base
    return None

def resolve_wordlist(path: str) -> str:
    """Relocate a SecLists path to the actual install base; return the resolved path."""
    if not path:
        return path
    if Path(path).is_file():
        return path
    p = Path(path)
    parts = [x.lower() for x in p.parts]
    for marker in ("seclists",):
        if marker in parts:
            idx = parts.index(marker)
            tail = Path(*p.parts[idx + 1:])
            base = find_seclists_base()
            if base:
                candidate = Path(base) / tail
                if candidate.is_file():
                    return str(candidate)
    return path

@dataclass
class ToolConfig:
    nuclei_enabled: bool = True
    nuclei_rate_limit: int = 150
    nuclei_max_rate_limit: int = 150
    nuclei_stats: bool = True
    nuclei_stats_interval: int = 60
    nuclei_single_line: bool = False
    nuclei_scan_strategy: str = ""
    nuclei_extra: list[str] = field(default_factory=list)

    feroxbuster_enabled: bool = True
    feroxbuster_words_wordlist: str = "/usr/share/seclists/Discovery/Web-Content/raft-large-words-lowercase.txt"
    feroxbuster_files_wordlist: str = "/usr/share/seclists/Discovery/Web-Content/raft-large-files-lowercase.txt"
    feroxbuster_threads: int = 10
    feroxbuster_depth: int = 3
    feroxbuster_rate_limit: int = 20
    feroxbuster_rate_mode: str = "auto_tune_capped"
    feroxbuster_scan_limit: int = 2
    feroxbuster_time_limit: str = "30m"
    feroxbuster_client_time_budget: str = ""
    feroxbuster_timeout: int = 7
    feroxbuster_filter_similar: bool = True
    universal_critical_enabled: bool = True
    deep_raft_on_unknown: bool = False
    ferox_mode: str = "w"
    ferox_wordlist_size: str = "m"
    ferox_custom_wordlist: str = ""
    ffuf_wordlist_size: str = "m"
    feroxbuster_progress_interval: int = 30
    feroxbuster_stuck_timeout: int = 600
    feroxbuster_status_codes: str = "200,204,301,302,307,308,401,403,405,500"
    nomore403_enabled: bool = True
    nomore403_script: str = "nomore403"
    nomore403_payloads_dir: str = ""
    nomore403_safe_mode: bool = True
    httpx_enabled: bool = True
    httpx_retries: int = 3
    katana_enabled: bool = True
    katana_depth: int = 2
    gau_enabled: bool = True
    gau_extra: list[str] = field(default_factory=list)
    feroxbuster_parallel: int = 10
    feroxbuster_extensions: str = "php,html,txt,asp,aspx,jsp,json,xml"
    feroxbuster_dont_filter: bool = True
    reprobe_403: bool = True
    ffuf_enabled: bool = True
    ffuf_wordlist: str = "/usr/share/seclists/Discovery/Web-Content/raft-large-directories.txt"
    ffuf_words_wordlist: str = "/usr/share/seclists/Discovery/Web-Content/raft-large-directories.txt"
    ffuf_files_wordlist: str = "/usr/share/seclists/Discovery/Web-Content/raft-large-files-lowercase.txt"
    ffuf_extensions: str = "php,html,txt,asp,aspx,jsp,json"
    ffuf_dirs_only: bool = True
    ffuf_progress_interval: int = 30
    forward_proxy: str = ""
    ffuf_match_codes: str = "200,204,301,302,307,308,401,403,405,500"
    ffuf_threads: int = 3
    ffuf_grace_secs: int = 90
    ffuf_error_ratio: float = 0.70
    ffuf_error_min_reqs: int = 100
    ffuf_stall_secs: int = 120
    ffuf_stall_rate: int = 1
    ffuf_health_recheck_secs: int = 120
    ffuf_rate: int = 0
    ffuf_extra: list[str] = field(default_factory=list)
    ffuf_feed_feroxbuster: bool = True
    feroxbuster_extra: list[str] = field(default_factory=list)

    testssl_enabled: bool = True
    testssl_jsonfile: bool = True
    testssl_csvfile: bool = True
    testssl_phone_out: bool = False
    testssl_add_ca: str = ""
    testssl_extra: list[str] = field(default_factory=list)

    sns_enabled: bool = True
    sns_threads: int = 5
    sns_extra: list[str] = field(default_factory=list)

    sshaudit_enabled: bool = True
    sshaudit_extra: list[str] = field(default_factory=list)

    apiroute_enabled: bool = True
    apiroute_rps: float = 10.0
    apiroute_concurrency: int = 10
    apiroute_timeout: float = 10.0
    apiroute_threshold: float = 0.5
    # allow state-changing HTTP methods
    apiroute_allow_writes: bool = False

    vhostfinder_enabled: bool = True
    vhostfinder_threshold: float = 0.9
    vhostfinder_concurrency: int = 10
    vhostfinder_rps: float = 0.0
    vhostfinder_timeout: float = 10.0
    vhostfinder_http2: bool = False
    vhostfinder_rdns: bool = False
    vhostfinder_sni_mismatch: bool = False
    vhostfinder_wordlist: str = ""

    favicon_enabled: bool = True
    httpx_bin: str = "httpx"

    apispec_enabled: bool = True
    graphql_enabled: bool = True
    nuclei_network_enabled: bool = True
    apiproto_enabled: bool = True

    # Cross-signal candidate-generation layer (opt-in; default OFF). The fuzzers
    # read these; coagula_tool_config must thread each one from Config (site 3).
    candidate_gen_enabled: bool = False
    candidate_crawl_mining_enabled: bool = True
    candidate_params_enabled: bool = True
    candidate_feedback_enabled: bool = True
    candidate_feed_ffuf: bool = True
    candidate_feed_ferox: bool = True
    candidate_per_host_cap: int = 2000
    candidate_per_hit_cap: int = 50
    candidate_ranker: str = "deterministic"
    candidate_rank_w_src: float = 2.0
    candidate_rank_w_freq: float = 1.0
    candidate_rank_w_tech: float = 1.5
    candidate_rank_w_obs: float = 1.0
    candidate_rank_w_hit: float = 3.0
    candidate_soft404_probes: int = 3
    candidate_soft404_strategies: int = 4
    candidate_min_source_trust: float = 0.0
    # live-probe bounds (R6): a small PER-ORIGIN request cap, a consecutive-failure
    # tarpit backstop, and a default wall-clock budget used when the engagement's
    # feroxbuster_client_time_budget is unset. These bound the Tier-2 probe only.
    candidate_probe_max_requests: int = 300
    candidate_probe_max_consecutive_none: int = 10
    candidate_probe_time_budget: str = "10m"
    bigquery_paths_enabled: bool = False
    bigquery_date: str = ""
    bigquery_cap_gb: float = 5.0

def _forward_proxy_from_runmode() -> str:
    """Return the forwarding proxy stashed by the startup interview, if set."""
    try:
        from .aspect import answer, has_answer
        if has_answer("forward_proxy"):
            return answer("forward_proxy", "") or ""
    except Exception:  # noqa: BLE001
        pass
    return ""

def coagula_tool_config(cfg) -> "ToolConfig":
    """Build a ToolConfig from a phase-0 Config."""
    return ToolConfig(
        nuclei_enabled=cfg.nuclei_enabled,
        nuclei_rate_limit=cfg.nuclei_rate_limit,
        nuclei_max_rate_limit=cfg.nuclei_max_rate_limit,
        nuclei_extra=cfg.nuclei_extra,
        nuclei_scan_strategy=getattr(cfg, "nuclei_scan_strategy", ""),
        feroxbuster_enabled=cfg.feroxbuster_enabled,
        feroxbuster_words_wordlist=resolve_wordlist(cfg.feroxbuster_words_wordlist),
        feroxbuster_files_wordlist=resolve_wordlist(cfg.feroxbuster_files_wordlist),
        feroxbuster_threads=cfg.feroxbuster_threads,
        feroxbuster_depth=cfg.feroxbuster_depth,
        feroxbuster_rate_limit=cfg.feroxbuster_rate_limit,
        feroxbuster_rate_mode=getattr(cfg, "feroxbuster_rate_mode", "auto_tune_capped"),
        feroxbuster_scan_limit=cfg.feroxbuster_scan_limit,
        feroxbuster_time_limit=getattr(cfg, "feroxbuster_time_limit", "30m"),
        feroxbuster_client_time_budget=getattr(cfg, "feroxbuster_client_time_budget", ""),
        feroxbuster_timeout=getattr(cfg, "feroxbuster_timeout", 7),
        feroxbuster_filter_similar=getattr(cfg, "feroxbuster_filter_similar", True),
        universal_critical_enabled=getattr(cfg, "universal_critical_enabled", True),
        deep_raft_on_unknown=getattr(cfg, "deep_raft_on_unknown", False),
        ferox_mode=getattr(cfg, "ferox_mode", "w"),
        ferox_wordlist_size=getattr(cfg, "ferox_wordlist_size", "m"),
        ferox_custom_wordlist=getattr(cfg, "ferox_custom_wordlist", ""),
        ffuf_wordlist_size=getattr(cfg, "ffuf_wordlist_size", "m"),
        feroxbuster_progress_interval=getattr(cfg, "feroxbuster_progress_interval", 30),
        feroxbuster_stuck_timeout=getattr(cfg, "feroxbuster_stuck_timeout", 600),
        nomore403_enabled=getattr(cfg, "nomore403_enabled", True),
        nomore403_script=getattr(cfg, "nomore403_script", "nomore403"),
        nomore403_payloads_dir=getattr(cfg, "nomore403_payloads_dir", ""),
        nomore403_safe_mode=getattr(cfg, "nomore403_safe_mode", True),
        httpx_enabled=getattr(cfg, "httpx_enabled", True),
        httpx_retries=getattr(cfg, "httpx_retries", 3),
        katana_enabled=getattr(cfg, "katana_enabled", True),
        katana_depth=getattr(cfg, "katana_depth", 2),
        gau_enabled=getattr(cfg, "gau_enabled", True),
        gau_extra=getattr(cfg, "gau_extra", []),
        feroxbuster_parallel=cfg.feroxbuster_parallel,
        feroxbuster_extensions=cfg.feroxbuster_extensions,
        feroxbuster_status_codes=getattr(cfg, "feroxbuster_status_codes",
                                         "200,204,301,302,307,308,401,403,405,500"),
        feroxbuster_dont_filter=getattr(cfg, "feroxbuster_dont_filter", True),
        reprobe_403=getattr(cfg, "reprobe_403", True),
        feroxbuster_extra=cfg.feroxbuster_extra,
        ffuf_enabled=getattr(cfg, "ffuf_enabled", True),
        ffuf_wordlist=resolve_wordlist(getattr(cfg, "ffuf_wordlist",
                              "/usr/share/seclists/Discovery/Web-Content/raft-large-directories.txt")),
        ffuf_words_wordlist=resolve_wordlist(getattr(cfg, "ffuf_words_wordlist",
                              "/usr/share/seclists/Discovery/Web-Content/raft-large-directories.txt")),
        ffuf_files_wordlist=resolve_wordlist(getattr(cfg, "ffuf_files_wordlist",
                              "/usr/share/seclists/Discovery/Web-Content/raft-large-files-lowercase.txt")),
        ffuf_extensions=getattr(cfg, "ffuf_extensions", "php,html,txt,asp,aspx,jsp,json"),
        ffuf_dirs_only=getattr(cfg, "ffuf_dirs_only", True),
        ffuf_progress_interval=getattr(cfg, "ffuf_progress_interval", 30),
        forward_proxy=(_forward_proxy_from_runmode()
                       or getattr(cfg, "forward_proxy", "")),
        ffuf_match_codes=getattr(cfg, "ffuf_match_codes",
                                 "200,204,301,302,307,308,401,403,405,500"),
        ffuf_threads=getattr(cfg, "ffuf_threads", 3),
        ffuf_rate=getattr(cfg, "ffuf_rate", 0),
        ffuf_extra=getattr(cfg, "ffuf_extra", []),
        ffuf_feed_feroxbuster=getattr(cfg, "ffuf_feed_feroxbuster", True),
        testssl_enabled=cfg.testssl_enabled,
        testssl_jsonfile=cfg.testssl_jsonfile,
        testssl_csvfile=cfg.testssl_csvfile,
        testssl_phone_out=cfg.testssl_phone_out,
        testssl_add_ca=cfg.testssl_add_ca,
        testssl_extra=cfg.testssl_extra,
        apiroute_enabled=getattr(cfg, "apiroute_enabled", True),
        apiroute_rps=getattr(cfg, "apiroute_rps", 10.0),
        apiroute_concurrency=getattr(cfg, "apiroute_concurrency", 10),
        apiroute_timeout=getattr(cfg, "apiroute_timeout", 10.0),
        apiroute_threshold=getattr(cfg, "apiroute_threshold", 0.5),
        apiroute_allow_writes=getattr(cfg, "apiroute_allow_writes", False),
        vhostfinder_enabled=getattr(cfg, "vhostfinder_enabled", True),
        vhostfinder_threshold=getattr(cfg, "vhostfinder_threshold", 0.9),
        vhostfinder_concurrency=getattr(cfg, "vhostfinder_concurrency", 10),
        vhostfinder_rps=getattr(cfg, "vhostfinder_rps", 0.0),
        vhostfinder_timeout=getattr(cfg, "vhostfinder_timeout", 10.0),
        vhostfinder_http2=getattr(cfg, "vhostfinder_http2", False),
        vhostfinder_rdns=getattr(cfg, "vhostfinder_rdns", False),
        vhostfinder_sni_mismatch=getattr(cfg, "vhostfinder_sni_mismatch", False),
        vhostfinder_wordlist=getattr(cfg, "vhostfinder_wordlist", ""),
        favicon_enabled=getattr(cfg, "favicon_enabled", True),
        httpx_bin=getattr(cfg, "httpx_bin", "httpx"),
        apispec_enabled=getattr(cfg, "apispec_enabled", True),
        graphql_enabled=getattr(cfg, "graphql_enabled", True),
        nuclei_network_enabled=getattr(cfg, "nuclei_network_enabled", True),
        apiproto_enabled=getattr(cfg, "apiproto_enabled", True),
        candidate_gen_enabled=getattr(cfg, "candidate_gen_enabled", False),
        candidate_crawl_mining_enabled=getattr(cfg, "candidate_crawl_mining_enabled", True),
        candidate_params_enabled=getattr(cfg, "candidate_params_enabled", True),
        candidate_feedback_enabled=getattr(cfg, "candidate_feedback_enabled", True),
        candidate_feed_ffuf=getattr(cfg, "candidate_feed_ffuf", True),
        candidate_feed_ferox=getattr(cfg, "candidate_feed_ferox", True),
        candidate_per_host_cap=getattr(cfg, "candidate_per_host_cap", 2000),
        candidate_per_hit_cap=getattr(cfg, "candidate_per_hit_cap", 50),
        candidate_ranker=getattr(cfg, "candidate_ranker", "deterministic"),
        candidate_rank_w_src=getattr(cfg, "candidate_rank_w_src", 2.0),
        candidate_rank_w_freq=getattr(cfg, "candidate_rank_w_freq", 1.0),
        candidate_rank_w_tech=getattr(cfg, "candidate_rank_w_tech", 1.5),
        candidate_rank_w_obs=getattr(cfg, "candidate_rank_w_obs", 1.0),
        candidate_rank_w_hit=getattr(cfg, "candidate_rank_w_hit", 3.0),
        candidate_soft404_probes=getattr(cfg, "candidate_soft404_probes", 3),
        candidate_soft404_strategies=getattr(cfg, "candidate_soft404_strategies", 4),
        candidate_min_source_trust=getattr(cfg, "candidate_min_source_trust", 0.0),
        candidate_probe_max_requests=getattr(cfg, "candidate_probe_max_requests", 300),
        candidate_probe_max_consecutive_none=getattr(
            cfg, "candidate_probe_max_consecutive_none", 10),
        candidate_probe_time_budget=getattr(cfg, "candidate_probe_time_budget", "10m"),
        bigquery_paths_enabled=getattr(cfg, "bigquery_paths_enabled", False),
        bigquery_date=getattr(cfg, "bigquery_date", ""),
        bigquery_cap_gb=getattr(cfg, "bigquery_cap_gb", 5.0),
    )

def _confirm(prompt: str, assume_yes: bool = False) -> bool:
    from .aspect import is_unattended
    if assume_yes or is_unattended():
        return True
    try:
        ans = input(f"{prompt} [y/N] ").strip().lower()
    except EOFError:
        return False
    return ans in ("y", "yes")

def _choose(prompt: str, options: dict[str, str], default: str,
            assume_yes: bool = False) -> str:
    """Single-choice prompt; return the chosen key or `default`."""
    from .aspect import is_unattended
    if assume_yes or is_unattended():
        return default
    opt_str = "  ".join(f"[{k}] {v}" for k, v in options.items())
    try:
        ans = input(f"{prompt}\n  {opt_str}\n  choice (default {default}): ").strip().lower()
    except EOFError:
        return default
    return ans if ans in options else default

def _ask_text(prompt: str, default: str = "") -> str:
    """Free-text prompt; return the entered string or `default`."""
    from .aspect import is_unattended
    if is_unattended():
        return default
    try:
        ans = input(f"{prompt} ").strip()
    except EOFError:
        return default
    return ans or default

def emit_target_files(outdir: Path,
                      web_probes: list[ProbeResult],
                      groups: dict[str, list[ClassifiedEndpoint]],
                      recon_domains=None) -> dict[str, Path]:
    """Write the input files each tool consumes; return a map of name->path."""
    outdir.mkdir(parents=True, exist_ok=True)
    paths: dict[str, Path] = {}
    _recon = {str(d).strip().lower().rstrip(".") for d in (recon_domains or []) if d}

    def _norm_apex(h: str) -> str:
        h = (h or "").lower().rstrip(".")
        return h[4:] if h.startswith("www.") else h

    def _redirect_dest_if_recon(p):
        """Return (dest_url, dest_host) if this redirect targets a recon domain."""
        if not _recon:
            return None
        loc = (p.redirect_location or "").strip()
        if not loc:
            return None
        from urllib.parse import urlparse
        try:
            dst = urlparse(loc if "://" in loc else f"//{loc}")
        except ValueError:
            return None
        host = (dst.hostname or "").lower().rstrip(".")
        if not host:
            return None
        if _norm_apex(host) not in {_norm_apex(d) for d in _recon}:
            return None
        scheme = dst.scheme or ("https" if loc.lower().startswith("https") else "https")
        port = f":{dst.port}" if dst.port else ""
        return (f"{scheme}://{host}{port}/", host)

    def _is_http_to_https_self(p) -> bool:
        loc = (p.redirect_location or "").strip()
        if not loc or p.scheme != "http":
            return False
        from urllib.parse import urlparse
        try:
            dst = urlparse(loc if "://" in loc else f"//{loc}")
            dst_host = (dst.hostname or "").lower()
        except ValueError:
            return False
        return (loc.lower().startswith("https") and dst_host == p.host.lower())

    live_urls = []
    confirmed_redirect_hosts: list[str] = []
    https_hosts = {p.host.lower() for p in web_probes
                   if p.scheme == "https" and p.status is not None}
    for p in web_probes:
        if not (p.scheme and p.status is not None):
            continue
        if not p.is_redirect:
            live_urls.append(p.url)
        elif not (_is_http_to_https_self(p) and p.host.lower() in https_hosts):
            live_urls.append(p.url)
            dest = _redirect_dest_if_recon(p)
            if dest:
                live_urls.append(dest[0])
                confirmed_redirect_hosts.append(dest[1])
    _seen = set()
    _deduped = []
    for u in live_urls:
        if u not in _seen:
            _seen.add(u)
            _deduped.append(u)
    live_urls = _deduped
    web_file = outdir / "web_urls.txt"
    web_file.write_text("\n".join(live_urls) + ("\n" if live_urls else ""))
    paths["web_urls"] = web_file

    if confirmed_redirect_hosts:
        crh = sorted(set(confirmed_redirect_hosts))
        rc_file = outdir / "confirmed_redirect_hosts.txt"
        rc_file.write_text("\n".join(crh) + "\n")
        paths["redirect_confirmed"] = rc_file
        print(f"[redirect] {len(crh)} target(s) redirect to a declared recon "
              f"domain: {', '.join(crh)}")

    redirects = [p for p in web_probes if p.is_redirect]
    redir_lines = [
        f"{p.url}\t{p.status}\t{p.redirect_location or '(no Location header)'}"
        for p in redirects
    ]
    redir_file = outdir / "redirects.tsv"
    redir_file.write_text(
        ("# origin\tstatus\tredirected_to (destination NOT scanned)\n"
         + "\n".join(redir_lines) + ("\n" if redir_lines else ""))
    )
    paths["redirects"] = redir_file

    tls_eps = sorted({f"{e.host}:{e.port}" for e in groups.get("tls", [])})
    tls_file = outdir / "tls_endpoints.txt"
    tls_file.write_text("\n".join(tls_eps) + ("\n" if tls_eps else ""))
    paths["tls_endpoints"] = tls_file

    review_lines = []
    for cls in ("auth_surface", "other"):
        for e in groups.get(cls, []):
            review_lines.append(f"{cls}\t{e.host}:{e.port}\t{e.service}\t{e.banner}")
    review_file = outdir / "manual_review.tsv"
    review_file.write_text("\n".join(review_lines) + ("\n" if review_lines else ""))
    paths["manual_review"] = review_file

    return paths

def _log_and_run(cmd: list[str], command_log: Path, dry_run: bool,
                 log_path=None) -> int:
    """Run an external tool, logging the command and streaming its output to disk."""
    with open(command_log, "a") as log:
        log.write(" ".join(cmd) + "\n")
    if dry_run:
        print("[dry-run]", " ".join(cmd))
        return 0
    if log_path is None:
        tool = Path(cmd[0]).name or "tool"
        log_path = Path(command_log).parent / f"{tool}.log"
    try:
        with open(log_path, "ab") as lf:
            lf.write(b"\n$ " + " ".join(cmd).encode("utf-8", "replace") + b"\n")
            lf.flush()
            from . import vitals as resources
            proc = subprocess.Popen(cmd, stdout=lf, stderr=subprocess.STDOUT,
                                    **resources.popen_kwargs())
            try:
                return proc.wait()
            finally:
                # kill the process tree on skip/cancel
                if proc.poll() is None:
                    resources.kill_tree(proc)
    except OSError as e:
        print(f"[run] could not open log {log_path}: {e}, running uncaptured")
        return subprocess.run(cmd, check=False).returncode

def run_nuclei(tc: ToolConfig, web_file: Path, outdir: Path,
               command_log: Path, assume_yes: bool = False, dry_run: bool = False,
               takeover_only: bool = False, out_prefix: str = "nuclei") -> None:
    if not tc.nuclei_enabled:
        return
    if not _file_has_real_targets(web_file):
        label = "takeover" if takeover_only else "web"
        print(f"[nuclei] no {label} targets, skipping "
              f"(target file empty or blank-only: {web_file})")
        return
    if shutil.which("nuclei") is None and not dry_run:
        print("[nuclei] 'nuclei' not found on PATH, skipping")
        return
    try:
        from . import scribe as _audit
        _audit.seal_targets(outdir, out_prefix,
                            web_file.read_text(errors="replace").splitlines())
    except Exception:  # noqa: BLE001
        pass
    rl = min(tc.nuclei_rate_limit, tc.nuclei_max_rate_limit)
    n = len(web_file.read_text(errors="replace").splitlines())
    if takeover_only:
        print(f"[nuclei] TAKEOVER pass: {n} target(s) (incl. out-of-scope subs), "
              f"takeover templates only, -rl {rl}")
        prompt = "Run nuclei TAKEOVER-only pass against the full subdomain pool?"
    else:
        print(f"[nuclei] FULL pass: {n} in-scope web target(s), full template set, "
              f"-rl {rl}")
        prompt = "Run nuclei FULL template pass against the in-scope web list?"
    if not _confirm(prompt, assume_yes):
        print("[nuclei] skipped by operator")
        return
    out_txt = outdir / f"{out_prefix}.txt"
    out_jsonl = outdir / f"{out_prefix}.jsonl"

    cmd = ["nuclei", "-l", str(web_file), "-rl", str(rl),
           "-o", str(out_txt), "-jsonl-export", str(out_jsonl)]
    if takeover_only:
        cmd += ["-tags", "takeover"]
    elif getattr(tc, "nuclei_scan_strategy", ""):
        cmd += ["-ss", tc.nuclei_scan_strategy]
    if tc.nuclei_stats:
        cmd += ["-stats", "-stats-interval", str(tc.nuclei_stats_interval)]
    if getattr(tc, "forward_proxy", ""):
        cmd += ["-proxy", tc.forward_proxy]
    cmd += [*tc.nuclei_extra]
    _log_and_run(cmd, command_log, dry_run)
    if not dry_run:
        print(f"[nuclei] findings: {out_txt}  |  structured: {out_jsonl}")
        _nuclei_detect_outcome(outdir, out_prefix, out_jsonl, takeover_only)

def _nuclei_detect_outcome(outdir, prefix, out_jsonl, takeover_only=False,
                           requests_sent=None, errors_seen=None):
    """Record a nuclei success/failure verdict from findings and error rate."""
    if takeover_only:
        return
    from pathlib import Path
    n = 0
    try:
        p = Path(out_jsonl)
        if p.exists():
            n = sum(1 for ln in p.read_text(errors="replace").splitlines() if ln.strip())
    except OSError:
        n = 0
    try:
        from . import scribe as _audit

        have_stats = (requests_sent is not None and errors_seen is not None)
        err_ratio = (errors_seen / max(1, requests_sent)) if have_stats and requests_sent else None

        if n == 0:
            if err_ratio is not None and err_ratio >= 0.5:
                msg = (f"TOTAL FAILURE: nuclei errored on {errors_seen} of "
                       f"{requests_sent} requests ({err_ratio*100:.0f}%) and "
                       f"returned 0 findings, targets unreachable as invoked. "
                       f"Check the forwarding proxy is passed (-proxy), DNS/"
                       f"resolvers under the run's user, and TLS/host reachability.")
            elif err_ratio is not None:
                msg = (f"TOTAL FAILURE: nuclei returned 0 findings despite "
                       f"{requests_sent} requests at a low error rate "
                       f"({err_ratio*100:.0f}%), a full pass on live webapps "
                       f"should surface info-level findings. Suspect templates not "
                       f"loaded/updated, a WAF blackholing responses, or a proxy "
                       f"swallowing them. Verify nuclei -update-templates and the "
                       f"target set by hand.")
            else:
                msg = ("TOTAL FAILURE: nuclei returned 0 findings on a live webapp "
                       "target set, a full pass should never be empty. Check "
                       "connectivity / proxy / templates / rate-limiting.")
            _audit.append_error(outdir, prefix, msg, completed=False)
            return

        if err_ratio is not None and err_ratio >= 0.5:
            _audit.append_error(
                outdir, prefix,
                f"DEGRADED: nuclei returned {n} finding(s) but errored on "
                f"{errors_seen}/{requests_sent} requests ({err_ratio*100:.0f}%), "
                f"results are partial; fix reachability (proxy/DNS/rate) and re-run.",
                completed=True)
            return
        if n < 5:
            _audit.append_error(
                outdir, prefix,
                f"RATE-LIMIT ADJUSTMENT NEEDED: nuclei returned only {n} match(es) "
                f"(<5), likely throttled; slow it down and re-run",
                completed=True)
    except Exception:  # noqa: BLE001
        pass

def _feroxbuster_rate_flags(tc: "ToolConfig") -> list[str]:
    """Build the request-rate CLI flags for feroxbuster from the configured mode."""
    mode = (getattr(tc, "feroxbuster_rate_mode", "auto_tune_capped") or "").strip()
    rate = str(tc.feroxbuster_rate_limit)
    if mode == "off":
        return []
    if mode == "auto_tune_uncapped":
        return ["--auto-tune"]
    if mode == "auto_tune_capped":
        return ["--auto-tune", "--rate-limit", rate]
    return ["--rate-limit", rate]

def _parse_duration_seconds(spec: str) -> int:
    """Parse a feroxbuster-style duration into whole seconds."""
    s = (spec or "").strip().lower()
    if not s:
        return 0
    import re as _re
    tokens = _re.findall(r"(\d+)\s*([smh])", s)
    if not tokens:
        return -1
    # reject trailing junk
    if "".join(n + u for n, u in tokens) != _re.sub(r"\s+", "", s):
        return -1
    mult = {"s": 1, "m": 60, "h": 3600}
    return sum(int(n) * mult[u] for n, u in tokens)


def run_feroxbuster(tc: ToolConfig, web_file: Path, outdir: Path,
                    command_log: Path, assume_yes: bool = False, dry_run: bool = False) -> None:
    if not tc.feroxbuster_enabled:
        return
    if not _file_has_real_targets(web_file):
        print(f"[feroxbuster] no web targets, skipping "
              f"(target file empty or blank-only: {web_file})")
        return
    if shutil.which("feroxbuster") is None and not dry_run:
        print("[feroxbuster] 'feroxbuster' not found on PATH, skipping")
        return
    try:
        from . import scribe as _audit
        _audit.seal_targets(outdir, "feroxbuster", web_file.read_text(errors="replace").splitlines())
    except Exception:  # noqa: BLE001
        pass

    n = len(web_file.read_text(errors="replace").splitlines())
    print(f"[feroxbuster] {n} web targets | -t {tc.feroxbuster_threads} "
          f"-d {tc.feroxbuster_depth} --rate-limit {tc.feroxbuster_rate_limit} "
          f"--scan-limit {tc.feroxbuster_scan_limit}")
    if not _confirm("Run feroxbuster against the web target list?", assume_yes):
        print("[feroxbuster] skipped by operator")
        return

    from .aspect import is_unattended, answer as _rm_answer
    if is_unattended():
        choice = _rm_answer("ferox_mode", getattr(tc, "ferox_mode", "w"))
    else:
        choice = _choose(
            "Wordlist mode?",
            {"w": "words + extensions",
             "f": "files only (no extensions)",
             "b": "both (words+ext, then files-bare)",
             "c": "custom wordlist (you provide the path)"},
            default="w", assume_yes=assume_yes,
        )
    passes: list[tuple[str, str, bool]] = []
    if choice == "c":
        if is_unattended():
            path = str(_rm_answer("ferox_custom_wordlist",
                                  getattr(tc, "ferox_custom_wordlist", "")) or "").strip()
        else:
            path = _ask_text("Path to custom wordlist:", default="").strip()
        if not path:
            print("[feroxbuster] no custom wordlist path given, skipping")
            return
        if not Path(path).is_file() and not dry_run:
            print(f"[feroxbuster] custom wordlist not found: {path}, skipping")
            return
        use_ext = _confirm("Apply file extensions to the custom wordlist?",
                           assume_yes=False if not assume_yes else True)
        passes.append(("custom", path, use_ext))
    else:
        from .ffuf_tool import _prompt_wordlist
        from . import wordlist_select
        default_size = _rm_answer("ferox_wordlist_size",
                                  getattr(tc, "ferox_wordlist_size", "m")) \
            if is_unattended() else "m"

        if choice in ("w", "b"):
            wl = wordlist_select.conjure_size("words", "feroxbuster",
                                             default_size=default_size, dry_run=dry_run)
            if not wl:
                wl = tc.feroxbuster_words_wordlist
            if not dry_run and not Path(wl).is_file():
                print(f"[feroxbuster] words wordlist not found: {wl}")
                wl = _prompt_wordlist(wl, "feroxbuster words", dry_run)
            if wl:
                passes.append(("words", wl, True))
        if choice in ("f", "b"):
            wl = wordlist_select.conjure_size("files", "feroxbuster",
                                             default_size=default_size, dry_run=dry_run)
            if not wl:
                wl = tc.feroxbuster_files_wordlist
            if not dry_run and not Path(wl).is_file():
                print(f"[feroxbuster] files wordlist not found: {wl}")
                wl = _prompt_wordlist(wl, "feroxbuster files", dry_run)
            if wl:
                passes.append(("files", wl, False))
    if not passes and not dry_run:
        print("[feroxbuster] no valid wordlist, skipping")
        return

    import threading, time as _time
    from urllib.parse import urlsplit
    from . import vitals as resources

    targets = [t.strip() for t in web_file.read_text(errors="replace").splitlines() if t.strip()]
    stuck_timeout = getattr(tc, "feroxbuster_stuck_timeout", 600)

    # per-client wall-clock budget
    _budget_spec = getattr(tc, "feroxbuster_client_time_budget", "") or ""
    _budget_s = _parse_duration_seconds(_budget_spec)
    if _budget_s < 0:
        print(f"[feroxbuster] WARNING: unparseable feroxbuster_client_time_budget "
              f"{_budget_spec!r}; client budget DISABLED for this run.")
        _budget_s = 0
    _budget_start = _time.monotonic()
    _budget_hit = {"done": False}

    def _budget_exceeded() -> bool:
        return _budget_s > 0 and (_time.monotonic() - _budget_start) >= _budget_s

    def _stop_for_budget(current: str, started_passes: bool) -> None:
        """Record the budget cut-short once for the report."""
        if _budget_hit["done"]:
            return
        idx = targets.index(current)
        not_started = targets[idx + 1:] if started_passes else targets[idx:]
        bits = []
        if started_passes:
            bits.append(f"{current} partially scanned")
        if not_started:
            bits.append(f"{len(not_started)} target(s) not scanned: "
                        + ", ".join(not_started[:20])
                        + (" ..." if len(not_started) > 20 else ""))
        msg = (f"client time budget {_budget_spec} spent after "
               f"{int(_time.monotonic() - _budget_start)}s; " + "; ".join(bits))
        print(f"[feroxbuster] {msg}")
        _audit.append_error(outdir, "feroxbuster",
                            "partial coverage: " + msg, completed=True)
        _budget_hit["done"] = True

    from . import ext_select
    from . import scribe as _audit
    _ext_index = ext_select.coagula_index(outdir)

    def _host_port_label(target: str) -> str:
        parts = urlsplit(target if "://" in target else "http://" + target)
        host = parts.hostname or "host"
        try:
            port = parts.port
        except ValueError:
            port = None
        if not port:
            port = 443 if parts.scheme == "https" else 80
        token = f"{host}_{port}"
        return "".join(c if (c.isalnum() or c in "-._") else "_" for c in token)

    def _run_one(target: str, out_json: Path, cmd: list) -> None:
        """Run feroxbuster against one target with a progress meter and stuck detector."""
        stop_flag = {"done": False}
        proc_holder = {"proc": None}

        def _progress_meter(json_path: Path):
            last_line = ""
            last_done = -1
            last_advance = _time.time()
            for _ in range(30):
                if json_path.exists():
                    break
                _time.sleep(1)
            while not stop_flag["done"]:
                try:
                    stats = _read_ferox_stats(json_path)
                    if stats:
                        done = stats.get("requests_made", 0)
                        total = stats.get("total_expected", 0)
                        dirs = stats.get("dirs_scanned", 0)
                        if total:
                            left = max(total - done, 0)
                            pct = (done / total * 100) if total else 0
                            line = (f"[ferox-progress] {target}: {left:,} reqs left · "
                                    f"{pct:.0f}% · {dirs} dir(s)")
                        else:
                            line = f"[ferox-progress] {target}: {done:,} reqs · {dirs} dir(s)"
                        if line != last_line:
                            print(line, flush=True)
                            last_line = line
                        if done > last_done:
                            last_done = done
                            last_advance = _time.time()
                        elif _time.time() - last_advance >= stuck_timeout:
                            mins = int(stuck_timeout // 60)
                            print(f"[feroxbuster] {target}: no progress for {mins} min "
                                  f"(stuck on runaway recursion?), killing this host "
                                  f"and moving on.", flush=True)
                            p = proc_holder.get("proc")
                            if p and p.poll() is None:
                                p.terminate()
                                try:
                                    p.wait(timeout=10)
                                except Exception:  # noqa: BLE001
                                    p.kill()
                            return
                except Exception:  # noqa: BLE001
                    pass
                _time.sleep(tc.feroxbuster_progress_interval)

        meter = threading.Thread(target=_progress_meter, args=(out_json,), daemon=True)
        meter.start()
        proc = None
        try:
            proc = subprocess.Popen(cmd, **resources.popen_kwargs())
            proc_holder["proc"] = proc
            proc.wait()
        except KeyboardInterrupt:
            resources.kill_tree(proc)
            raise
        except Exception as e:  # noqa: BLE001
            resources.kill_tree(proc)
            print(f"[feroxbuster] {target}: error: {e}, moving to next host.")
        finally:
            if proc is not None and proc.poll() is None:
                resources.kill_tree(proc)
            stop_flag["done"] = True
            meter.join(timeout=2)

    for target in targets:
        if not dry_run and _budget_exceeded():
            _stop_for_budget(target, started_passes=False)
            break
        _wl_override = ext_select.select_wordlist(target, _ext_index, "")
        _hv = ext_select.highvalue_file(target, _ext_index, outdir)
        # host's observed paths from BigQuery, and crawl-mined observed paths. Both are
        # the opt-in candidate-gen layer; W2: gate the BigQuery pass the SAME way ffuf
        # does (master switch AND candidate_feed_ferox) so candidate_feed_ferox=False
        # truly disables it and a default run with leftover bq_paths_* files stays
        # byte-identical to today.
        _bq = _mined = ""
        if (getattr(tc, "candidate_gen_enabled", False)
                and getattr(tc, "candidate_feed_ferox", True)):
            _bq = ext_select.bq_paths_file(target, outdir)
            _mined = ext_select.mined_paths_file(target, outdir)
        # random soft-404 path for --filter-similar-to
        _soft404 = ""
        if getattr(tc, "feroxbuster_filter_similar", False):
            import secrets as _secrets
            _soft404 = (target.rstrip("/") + "/nigredo_soft404_"
                        + _secrets.token_hex(8))
        # pass plan
        _univ = (ext_select.universal_critical_file(outdir)
                 if getattr(tc, "universal_critical_enabled", True) else "")
        _sig = ext_select.has_signal(target, _ext_index)
        target_passes = []
        if _univ:
            target_passes.append(("universal", _univ, False))
        if _bq:
            target_passes.append(("bqpaths", _bq, False))
            print(f"[feroxbuster] {target}: + BigQuery observed-paths pass (surgical)")
        if _mined:
            target_passes.append(("mined", _mined, False))
            print(f"[feroxbuster] {target}: + crawl-mined observed-paths pass")
        if _hv:
            target_passes.append(("highvalue", _hv, False))
            print(f"[feroxbuster] {target}: + high-value paths pass")
        if _wl_override:
            for _lbl, _wl, _ux in passes:
                target_passes.append((_lbl, _wl_override, _ux))
            print(f"[feroxbuster] {target}: tech wordlist -> {_wl_override}")
        elif _sig or getattr(tc, "deep_raft_on_unknown", False):
            target_passes.extend(passes)
        else:
            print(f"[feroxbuster] {target}: no tech signal, universal/critical "
                  f"list only (set deep_raft_on_unknown for the full raft pass)")
        if not target_passes:
            target_passes = passes

        _any_ext = any(ux for _, _, ux in target_passes)
        _plan_ext = (ext_select.select_extensions(target, _ext_index,
                                                   tc.feroxbuster_extensions)
                     if _any_ext else "none")
        _audit.record_targeting(outdir, "feroxbuster", target,
                                [wl for _, wl, _ in target_passes],
                                extensions=_plan_ext, highvalue=bool(_hv))
        _host_outputs = []
        for label, wordlist, use_ext in target_passes:
            if not dry_run and _budget_exceeded():
                _stop_for_budget(target, started_passes=True)
                break
            hp = _host_port_label(target)
            out_json = outdir / f"feroxbuster_{hp}_{label}.json"
            debug_log = outdir / f"feroxbuster_{hp}_{label}.debug.log"
            cmd = [
                "feroxbuster", "-u", target,
                "-w", wordlist,
                "-t", str(tc.feroxbuster_threads),
                "-d", str(tc.feroxbuster_depth),
                "--debug-log", str(debug_log),
            ]
            cmd += _feroxbuster_rate_flags(tc)
            cmd += [
                "--scan-limit", str(tc.feroxbuster_scan_limit),
                "--insecure",
                "--json",
                "-o", str(out_json),
            ]
            _tmo = int(getattr(tc, "feroxbuster_timeout", 7) or 0)
            if _tmo > 0:
                cmd += ["--timeout", str(_tmo)]
            _tl = str(getattr(tc, "feroxbuster_time_limit", "") or "").strip()
            if _tl:
                cmd += ["--time-limit", _tl]
            sc = getattr(tc, "feroxbuster_status_codes", "").strip()
            if sc:
                cmd += ["-s", sc]
            if getattr(tc, "feroxbuster_dont_filter", True):
                cmd += ["--dont-filter"]
            if _soft404:
                cmd += ["--filter-similar-to", _soft404]
            if getattr(tc, "forward_proxy", ""):
                cmd += ["--proxy", tc.forward_proxy]
            if use_ext:
                exts = ext_select.select_extensions(
                    target, _ext_index, tc.feroxbuster_extensions)
                if exts:
                    cmd += ["-x", exts]
                    if exts != tc.feroxbuster_extensions:
                        print(f"[feroxbuster] {target}: tech-targeted extensions "
                              f"-> {exts} (was {tc.feroxbuster_extensions})")
            cmd += tc.feroxbuster_extra

            with open(command_log, "a") as log:
                log.write(" ".join(cmd) + "\n")
            if dry_run:
                print(f"[dry-run] ({label}) " + " ".join(cmd))
                continue
            print(f"[feroxbuster] {label} pass · {target} -> {out_json}")
            _run_one(target, out_json, cmd)
            _host_outputs.append(out_json)
        if _host_outputs:
            _ok = sum(1 for j in _host_outputs if _audit.output_nonempty(j))
            _err = _tmo_n = _rl_n = 0
            for _j in _host_outputs:
                _st = _read_ferox_stats(_j) or {}
                _err += int(_st.get("errors", 0) or 0)
                _tmo_n += int(_st.get("timeouts", 0) or 0)
                _rl_n += int(_st.get("rate_limited", 0) or 0)
            _note = f"{_ok}/{len(_host_outputs)} pass(es) produced output"
            if _err or _tmo_n or _rl_n:
                _note += (f"; feroxbuster errors={_err} timeouts={_tmo_n} "
                          f"429s={_rl_n} (host pushed back, coverage may be partial)")
            _audit.record_outcome(outdir, "feroxbuster", target, _note)

def _read_ferox_stats(json_path: Path) -> dict | None:
    """Read the latest statistics event from feroxbuster's --json output."""
    try:
        lines = json_path.read_text(errors="ignore").splitlines()
    except OSError:
        return None
    latest = None
    for ln in reversed(lines):
        ln = ln.strip()
        if not ln or '"statistics"' not in ln and '"type"' not in ln:
            continue
        try:
            obj = json.loads(ln)
        except ValueError:
            continue
        if obj.get("type") == "statistics" or "requests" in obj:
            latest = obj
            break
    if latest is None:
        return None
    return {
        "requests_made": latest.get("requests", latest.get("requests_made", 0)),
        "total_expected": latest.get("expected_per_scan", 0) * max(latest.get("total_scans", 1), 1)
                          if latest.get("expected_per_scan") else latest.get("total_expected", 0),
        "dirs_scanned": latest.get("dirs_scanned", latest.get("total_scans", 0)),
        # reliability counters, for visibility only
        "errors": latest.get("errors", 0),
        "timeouts": latest.get("timeouts", 0),
        "rate_limited": latest.get("status_429s", 0),
    }

def run_testssl(tc: ToolConfig, tls_file: Path, outdir: Path,
                command_log: Path, assume_yes: bool = False, dry_run: bool = False) -> None:
    if not tc.testssl_enabled:
        return
    if not tls_file.exists() or tls_file.stat().st_size == 0:
        print("[testssl] no tls endpoints, skipping")
        return
    eps = tls_file.read_text(errors="replace").splitlines()
    if shutil.which("testssl.sh") is None and not dry_run:
        print("[testssl] 'testssl.sh' not found on PATH, skipping "
              "(symlink it into /usr/local/bin)")
        return
    print(f"[testssl] {len(eps)} TLS endpoints (full run: cert chain, expiry, "
          f"self-signed, SAN/private-info, protocols)")
    if not _confirm("Run testssl.sh against the TLS endpoints?", assume_yes):
        print("[testssl] skipped by operator")
        return
    for ep in eps:
        safe = ep.replace(":", "_")
        cmd = ["testssl.sh", "--quiet", "--warnings", "batch",
               "--logfile", str(outdir / f"testssl_{safe}.log")]
        if tc.testssl_csvfile:
            cmd += ["--csvfile", str(outdir / f"testssl_{safe}.csv")]
        if tc.testssl_jsonfile:
            cmd += ["--jsonfile-pretty", str(outdir / f"testssl_{safe}.json")]
        if tc.testssl_phone_out:
            cmd += ["--phone-out"]
        if tc.testssl_add_ca:
            cmd += ["--add-ca", tc.testssl_add_ca]
        cmd += [*tc.testssl_extra, ep]
        _log_and_run(cmd, command_log, dry_run)
        if not dry_run:
            _outs = [f"testssl_{safe}.log"]
            if tc.testssl_csvfile:
                _outs.append(f"testssl_{safe}.csv")
            if tc.testssl_jsonfile:
                _outs.append(f"testssl_{safe}.json")
            print(f"[testssl] {ep} -> " + " + ".join(_outs))

def _probe_http_server(url: str, timeout: int = 8) -> tuple[str, str]:
    """Fetch a host's Server and X-Powered-By headers; return (server, x_powered_by)."""
    server, powered = "", ""
    cmd = ["curl", "-s", "-k", "-I", "--max-time", str(timeout), url]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True,
                             errors="replace", timeout=timeout + 4)
    except (subprocess.TimeoutExpired, OSError):
        return ("", "")
    for line in (res.stdout or "").splitlines():
        low = line.lower()
        if low.startswith("server:"):
            server = line.split(":", 1)[1].strip()
        elif low.startswith("x-powered-by:"):
            powered = line.split(":", 1)[1].strip()
    return (server, powered)

def run_sns(tc: ToolConfig, web_urls: "list[str]", outdir: Path,
            command_log: Path, assume_yes: bool = False, dry_run: bool = False) -> None:
    """Run the SNS IIS short-name check per resolved web URL."""
    if not tc.sns_enabled:
        return
    if not web_urls:
        print("[sns] no resolved web URLs, skipping")
        return
    if shutil.which("sns") is None and not dry_run:
        print("[sns] 'sns' binary not found on PATH, skipping (install sw33tLie/sns)")
        return
    print(f"[sns] {len(web_urls)} web URL(s), check-only, threads {tc.sns_threads}")
    if not _confirm("Run SNS (IIS short-name check) against the resolved web URLs?", assume_yes):
        print("[sns] skipped by operator")
        return
    for raw_url in web_urls:
        url = _strip_default_port(raw_url)
        hostport_url = url.split("://", 1)[-1].split("/")[0]
        _host = hostport_url.split(":")[0]
        if ":" in hostport_url:
            _port = hostport_url.split(":")[1]
        else:
            _port = "443" if url.startswith("https") else "80"
        safe = f"{_host}_{_port}"
        out_txt = outdir / f"sns_{safe}.txt"
        cmd = ["sns", "--check", "-u", url, "-t", str(tc.sns_threads), *tc.sns_extra]
        with open(command_log, "a") as log:
            log.write(" ".join(cmd) + f"  > {out_txt}\n")
        if dry_run:
            print("[dry-run]", " ".join(cmd), ">", out_txt)
            continue
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=600)
            out_txt.write_text((res.stdout or "") + (res.stderr or ""))
            verdict = "VULNERABLE" if "VULNERABLE" in (res.stdout or "").upper() else "not vulnerable"
            print(f"[sns] {url} -> {verdict}")
            tilde_vuln = "VULNERABLE" in (res.stdout or "").upper()
            try:
                from . import iis_recon
                iis_out = outdir / f"iis_{safe}.txt"
                # fetch real Server/X-Powered-By so iis_recon only fires on IIS
                srv_hdr, powered_by = _probe_http_server(url)
                finding = iis_recon.transmute(
                    url, outdir, command_log, tilde_vulnerable=tilde_vuln,
                    server_header=srv_hdr, tech=powered_by, dry_run=dry_run)
                if finding is not None:
                    lines = []
                    for row in finding.rows():
                        lines.append(" | ".join(row))
                    if lines:
                        iis_out.write_text("\n".join(lines) + "\n")
            except Exception as e:  # noqa: BLE001
                print(f"[iis] enrichment skipped: {e}")
        except subprocess.TimeoutExpired:
            out_txt.write_text("sns timeout\n")
            print(f"[sns] {url} -> timeout")
        except Exception as e:  # noqa: BLE001
            out_txt.write_text(f"sns error: {e}\n")
            print(f"[sns] {url} -> error: {e}")

def run_sshaudit(tc: ToolConfig, ssh_endpoints: "list[tuple[str, int]]", outdir: Path,
                 command_log: Path, assume_yes: bool = False, dry_run: bool = False) -> None:
    """Run ssh-audit against detected SSH endpoints, JSON output."""
    if not tc.sshaudit_enabled:
        return
    if not ssh_endpoints:
        print("[ssh-audit] no SSH endpoints, skipping")
        return
    if shutil.which("ssh-audit") is None and not dry_run:
        print("[ssh-audit] 'ssh-audit' not found on PATH, skipping (pip install ssh-audit)")
        return
    print(f"[ssh-audit] {len(ssh_endpoints)} SSH endpoint(s)")
    if not _confirm("Run ssh-audit against the detected SSH endpoints?", assume_yes):
        print("[ssh-audit] skipped by operator")
        return
    for host, port in ssh_endpoints:
        safe = f"{host}_{port}".replace(":", "_").replace("/", "_")
        out_json = outdir / f"sshaudit_{safe}.json"
        cmd = ["ssh-audit", "-j", "-p", str(port), *tc.sshaudit_extra, host]
        with open(command_log, "a") as log:
            log.write(" ".join(cmd) + f"  > {out_json}\n")
        if dry_run:
            print("[dry-run]", " ".join(cmd), ">", out_json)
            continue
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=120)
            out_json.write_text(res.stdout or "{}")
            print(f"[ssh-audit] {host}:{port} -> {out_json.name}")
        except subprocess.TimeoutExpired:
            out_json.write_text('{"error": "timeout"}')
            print(f"[ssh-audit] {host}:{port} -> timeout")
        except Exception as e:  # noqa: BLE001
            out_json.write_text(f'{{"error": "{e}"}}')
            print(f"[ssh-audit] {host}:{port} -> error: {e}")
