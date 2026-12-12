"""Phase runner: builds and executes nmap commands for each scan phase.

Always emits XML (-oX) so the handoff between phases is structured data, never
scraped stdout. Each phase is a thin, explicit command builder so the exact
nmap invocation is auditable and reproducible from the saved command log.
"""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from .config import Config, PhaseParams


class NmapNotFound(Exception):
    pass


class PrivilegeError(Exception):
    """Raised at preflight when a scan would run but nmap can't do raw scans as
    the current (non-root) user — i.e. it lacks cap_net_raw. A hard stop, NOT a
    soft phase-0 skip: the operator must grant the capability (or run under
    sudo) before any scanning starts, so a missing prerequisite fails fast
    instead of crashing deep into the run."""
    pass


def _require_nmap() -> str:
    path = shutil.which("nmap")
    if not path:
        raise NmapNotFound("nmap executable not found on PATH")
    return path


# Scan types that need raw sockets (SYN/stealth/UDP) or raw packet crafting (-O).
# A connect scan (-sT) is NOT here — it needs no privilege.
_RAW_SCAN_FLAGS = frozenset({"-sS", "-sA", "-sF", "-sN", "-sX", "-sU", "-O"})


def _needs_privileged(args: list[str]) -> bool:
    """True if this command uses a raw-socket scan type. When the pipeline runs
    as a normal user whose nmap carries cap_net_raw (setup.sh grants it), nmap
    still refuses raw sockets unless told to assume privilege, because it keys
    off euid==0. Passing --privileged forces it; under sudo it's a harmless
    no-op. Connect scans (-sT) never get it."""
    return any(a in _RAW_SCAN_FLAGS for a in args)


def require_raw_privilege(nmap_path: str, *, dry_run: bool = False) -> None:
    """Preflight hard stop: ensure raw scans can actually run before any scan
    starts. No-op under --dry-run, when running as root (euid 0, capability
    moot), or on a platform without geteuid. Otherwise raise PrivilegeError
    unless nmap carries cap_net_raw — a confirmed-missing OR unverifiable
    capability both stop the run, so a missing prerequisite fails fast instead
    of nmap erroring deep into the run or silently degrading to a connect scan.
    Prints a one-line confirmation on the happy path."""
    import os
    if dry_run or not hasattr(os, "geteuid") or os.geteuid() == 0:
        return
    cap = nmap_has_raw_cap(nmap_path)
    if cap is True:
        print("[preflight] nmap has cap_net_raw — raw scans run as non-root, "
              "no sudo needed")
        return
    reason = ("nmap is MISSING the cap_net_raw capability" if cap is False else
              "could not confirm nmap's raw-socket capability "
              "(getcap unavailable — install libcap2-bin)")
    raise PrivilegeError(
        f"{reason}. Raw scans (-sS, stealth -sA/-sF/-sN/-sX, -sU, -O) need it.\n"
        "  Grant it once (RE-APPLY after every nmap upgrade):\n"
        "    sudo setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip "
        f"{nmap_path}\n"
        "  …or re-run the whole pipeline under sudo.\n"
        "  (Fastest: re-run ./setup.sh and accept the nmap capability prompt.)")


def nmap_has_raw_cap(nmap_path: str = "") -> bool | None:
    """Whether nmap's file capabilities include cap_net_raw, read with getcap.
    True/False when getcap can tell us; None when we can't determine (getcap
    absent, not Linux, read error). Never raises — purely informational."""
    path = nmap_path or shutil.which("nmap")
    if not path:
        return None
    getcap = shutil.which("getcap")
    if not getcap:
        return None
    try:
        out = subprocess.run([getcap, path], capture_output=True, text=True,
                             timeout=5)
    except (OSError, subprocess.SubprocessError):
        return None
    return "cap_net_raw" in (out.stdout or "")


def _timing_and_rate(p: PhaseParams, defeat_rst: bool = False,
                     is_syn: bool = True) -> list[str]:
    args = [
        f"-T{p.timing_template}",
        "--min-rate", str(p.min_rate),
    ]
    # max_retries: 0 or negative = don't set it (let nmap use its own default)
    if getattr(p, "max_retries", 0) and p.max_retries > 0:
        args += ["--max-retries", str(p.max_retries)]
    args += ["--max-rtt-timeout", p.max_rtt_timeout]
    # host_timeout "0" (or empty) means NO timeout — never abandon a host
    # mid-scan, so slow/filtered hosts get fully enumerated.
    if p.host_timeout and str(p.host_timeout) not in ("0", "0s", "0m"):
        args += ["--host-timeout", p.host_timeout]
    # defeat RST rate-limiting: stops nmap throttling when a firewall
    # rate-limits RST replies. nmap ONLY accepts this with a SYN scan (-sS) — it
    # quits with an error on -sT/-sA/etc. So only add it for SYN scans. (The deep
    # scan is -sT by default, so it won't get this flag; the SYN sweep does.)
    if defeat_rst and is_syn:
        args.append("--defeat-rst-ratelimit")
    args.extend(p.extra_args)
    return args


class PhaseRunner:
    def __init__(self, cfg: Config, outdir: Path, dry_run: bool = False) -> None:
        self.cfg = cfg
        self.outdir = outdir
        self.dry_run = dry_run
        self.nmap = _require_nmap() if not dry_run else "nmap"
        self.command_log = outdir / "commands.log"

    def _run(self, args: list[str], xml_out: Path) -> Path:
        # -oX for structured parsing, -oN for human-readable auditing. Both are
        # kept so when a result looks wrong, the .nmap text file is easy to read
        # next to the .xml the tool parses.
        normal_out = xml_out.with_suffix(".nmap")
        # Force privileged mode on raw-socket scans so nmap uses the cap_net_raw
        # capability when we run as a non-root user (see _needs_privileged).
        priv = ["--privileged"] if _needs_privileged(args) else []
        cmd = [self.nmap, *priv, *args, "-oX", str(xml_out), "-oN", str(normal_out)]
        with open(self.command_log, "a") as log:
            log.write(" ".join(cmd) + "\n")
        if self.dry_run:
            print("[dry-run]", " ".join(cmd))
            return xml_out
        subprocess.run(cmd, check=True)
        return xml_out

    # ---- Phase 1: full-range SYN discovery sweep ----
    def sweep(self, targets: list[str]) -> Path:
        cfg = self.cfg
        args = ["-sS"]
        if cfg.pn:
            args.append("-Pn")
        # fold service/version + default scripts into the sweep (-sCV) to match
        # a single-pass workflow instead of splitting sweep/deep
        if getattr(cfg, "sweep_service_detection", False):
            args.extend(["-sV", "-sC"])
        args.extend(cfg.sweep_ports.split())
        args.extend(_timing_and_rate(cfg.sweep, getattr(cfg, 'defeat_rst_ratelimit', False)))
        args.extend(targets)
        return self._run(args, self.outdir / "phase1_sweep.xml")

    # ---- Phase 2: targeted deep scan on known-open ports ----
    def deep(self, target: str, port_spec: str) -> Path:
        cfg = self.cfg
        # Deep scan CHARACTERIZES already-known-open ports (the sweep found them),
        # so it uses -sT (full TCP connect) rather than -sS: -sV/-sC complete
        # connections anyway, and a full connect gives more reliable service
        # detection on a handful of known ports. (Configurable for the rare
        # stealth engagement that wants to minimize completed connections.)
        args = [getattr(cfg, "deep_scan_type", "-sT")]
        if cfg.pn:
            args.append("-Pn")
        if cfg.deep_service_detection:
            args.append("-sV")
        if cfg.deep_default_scripts:
            args.append("-sC")
        # -O (OS detection) is per-HOST and belongs on the sweep (once per host,
        # where the open/closed port mix it needs exists), not repeated per-port
        # on the deep scan. Off by default here.
        if getattr(cfg, "deep_os_detection", False):
            args.append("-O")
        args.extend(["-p", port_spec])
        # is_syn reflects the ACTUAL deep scan type: -sT/-sA/etc. are not SYN, so
        # SYN-only flags (--defeat-rst-ratelimit) must be suppressed. If an
        # operator sets deep_scan_type back to -sS, this correctly re-enables it.
        _deep_is_syn = getattr(cfg, "deep_scan_type", "-sT") == "-sS"
        args.extend(_timing_and_rate(cfg.deep,
                                     getattr(cfg, 'defeat_rst_ratelimit', False),
                                     is_syn=_deep_is_syn))
        args.append(target)
        safe = target.replace("/", "_").replace(":", "_")
        return self._run(args, self.outdir / f"phase2_deep_{safe}.xml")

    # ---- Optional: ACK firewall fingerprint ----
    def ack(self, target: str, port_spec: str) -> Path:
        cfg = self.cfg
        args = ["-sA"]
        if cfg.pn:
            args.append("-Pn")
        args.extend(["-p", port_spec])
        # -sA (ACK) is not a SYN scan -> no --defeat-rst-ratelimit
        args.extend(_timing_and_rate(cfg.sweep,
                                     getattr(cfg, 'defeat_rst_ratelimit', False),
                                     is_syn=False))
        args.append(target)
        safe = target.replace("/", "_").replace(":", "_")
        return self._run(args, self.outdir / f"phase3_ack_{safe}.xml")

    # ---- Optional: UDP scan on a curated port list ----
    def udp(self, target: str) -> Path:
        cfg = self.cfg
        args = ["-sU"]
        if cfg.pn:
            args.append("-Pn")
        args.extend(["-p", cfg.udp_ports])
        # -sU (UDP) is not a SYN scan -> no --defeat-rst-ratelimit
        args.extend(_timing_and_rate(cfg.deep,
                                     getattr(cfg, 'defeat_rst_ratelimit', False),
                                     is_syn=False))
        args.append(target)
        safe = target.replace("/", "_").replace(":", "_")
        return self._run(args, self.outdir / f"phase_udp_{safe}.xml")

    # ---- Stacked stealth sweeps: catch ports a SYN scan's filter drops ----
    def _stealth_sweep(self, scan_flag: str, tag: str,
                       targets: list[str]) -> Path:
        """Full-range sweep with an alternate TCP flag set (FIN/NULL/Xmas/ACK).
        Different flag combos slip past stateless firewalls that only watch for
        SYN, revealing ports a -sS sweep marked filtered."""
        cfg = self.cfg
        args = [scan_flag]
        if cfg.pn:
            args.append("-Pn")
        args.extend(cfg.sweep_ports.split())
        # stealth sweeps use FIN/NULL/Xmas/ACK flags — none are SYN, so the
        # SYN-only --defeat-rst-ratelimit must not be added.
        args.extend(_timing_and_rate(cfg.sweep,
                                     getattr(cfg, 'defeat_rst_ratelimit', False),
                                     is_syn=False))
        args.extend(targets)
        return self._run(args, self.outdir / f"phase_stack_{tag}.xml")

    def fin_sweep(self, targets: list[str]) -> Path:
        return self._stealth_sweep("-sF", "fin", targets)

    def null_sweep(self, targets: list[str]) -> Path:
        return self._stealth_sweep("-sN", "null", targets)

    def xmas_sweep(self, targets: list[str]) -> Path:
        return self._stealth_sweep("-sX", "xmas", targets)

    def ack_sweep(self, targets: list[str]) -> Path:
        return self._stealth_sweep("-sA", "ack", targets)

