"""Phase runner: builds and executes nmap commands for each scan phase."""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from .canon import Config, PhaseParams

class NmapNotFound(Exception):
    pass

class PrivilegeError(Exception):
    """Raised when nmap cannot do raw scans as the current user."""
    pass

def _require_nmap() -> str:
    path = shutil.which("nmap")
    if not path:
        raise NmapNotFound("nmap executable not found on PATH")
    return path

_RAW_SCAN_FLAGS = frozenset({"-sS", "-sA", "-sF", "-sN", "-sX", "-sU", "-O"})

def _needs_privileged(args: list[str]) -> bool:
    """True if this command uses a raw-socket scan type."""
    return any(a in _RAW_SCAN_FLAGS for a in args)

def require_raw_privilege(nmap_path: str, *, dry_run: bool = False) -> None:
    """Preflight check that raw scans can run; raises PrivilegeError if not."""
    import os
    if dry_run or not hasattr(os, "geteuid") or os.geteuid() == 0:
        return
    cap = nmap_has_raw_cap(nmap_path)
    if cap is True:
        print("[preflight] nmap has cap_net_raw, raw scans run as non-root, "
              "no sudo needed")
        return
    reason = ("nmap is MISSING the cap_net_raw capability" if cap is False else
              "could not confirm nmap's raw-socket capability "
              "(getcap unavailable, install libcap2-bin)")
    raise PrivilegeError(
        f"{reason}. Raw scans (-sS, stealth -sA/-sF/-sN/-sX, -sU, -O) need it.\n"
        "  Grant it once (RE-APPLY after every nmap upgrade):\n"
        "    sudo setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip "
        f"{nmap_path}\n"
        "  …or re-run the whole pipeline under sudo.\n"
        "  (Fastest: re-run ./setup.sh and accept the nmap capability prompt.)")

def nmap_has_raw_cap(nmap_path: str = "") -> bool | None:
    """Whether nmap's file capabilities include cap_net_raw; None if undeterminable."""
    path = nmap_path or shutil.which("nmap")
    if not path:
        return None
    getcap = shutil.which("getcap")
    if not getcap:
        return None
    try:
        out = subprocess.run([getcap, path], capture_output=True, text=True,
                             errors="replace", timeout=5)
    except (OSError, subprocess.SubprocessError):
        return None
    return "cap_net_raw" in (out.stdout or "")

def _timing_and_rate(p: PhaseParams, defeat_rst: bool = False,
                     is_syn: bool = True) -> list[str]:
    args = [
        f"-T{p.timing_template}",
        "--min-rate", str(p.min_rate),
    ]
    if getattr(p, "max_retries", 0) and p.max_retries > 0:
        args += ["--max-retries", str(p.max_retries)]
    args += ["--max-rtt-timeout", p.max_rtt_timeout]
    if p.host_timeout and str(p.host_timeout) not in ("0", "0s", "0m"):
        args += ["--host-timeout", p.host_timeout]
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
        normal_out = xml_out.with_suffix(".nmap")
        priv = ["--privileged"] if _needs_privileged(args) else []
        cmd = [self.nmap, *priv, *args, "-oX", str(xml_out), "-oN", str(normal_out)]
        with open(self.command_log, "a") as log:
            log.write(" ".join(cmd) + "\n")
        if self.dry_run:
            print("[dry-run]", " ".join(cmd))
            return xml_out
        subprocess.run(cmd, check=True)
        return xml_out

    def sweep(self, targets: list[str]) -> Path:
        cfg = self.cfg
        args = [getattr(cfg, "sweep_scan_type", "-sS")]
        if cfg.pn:
            args.append("-Pn")
        if getattr(cfg, "sweep_service_detection", False):
            args.extend(["-sV", "-sC"])
        args.extend(cfg.sweep_ports.split())
        _sweep_is_syn = getattr(cfg, "sweep_scan_type", "-sS") == "-sS"
        args.extend(_timing_and_rate(cfg.sweep,
                                     getattr(cfg, 'defeat_rst_ratelimit', False),
                                     is_syn=_sweep_is_syn))
        args.extend(targets)
        return self._run(args, self.outdir / "phase1_sweep.xml")

    def deep(self, target: str, port_spec: str) -> Path:
        cfg = self.cfg
        args = [getattr(cfg, "deep_scan_type", "-sT")]
        if cfg.pn:
            args.append("-Pn")
        if cfg.deep_service_detection:
            args.append("-sV")
        if cfg.deep_default_scripts:
            args.append("-sC")
        if getattr(cfg, "deep_os_detection", False):
            args.append("-O")
        args.extend(["-p", port_spec])
        _deep_is_syn = getattr(cfg, "deep_scan_type", "-sT") == "-sS"
        args.extend(_timing_and_rate(cfg.deep,
                                     getattr(cfg, 'defeat_rst_ratelimit', False),
                                     is_syn=_deep_is_syn))
        args.append(target)
        safe = target.replace("/", "_").replace(":", "_")
        return self._run(args, self.outdir / f"phase2_deep_{safe}.xml")

    def ack(self, target: str, port_spec: str) -> Path:
        cfg = self.cfg
        args = ["-sA"]
        if cfg.pn:
            args.append("-Pn")
        args.extend(["-p", port_spec])
        args.extend(_timing_and_rate(cfg.sweep,
                                     getattr(cfg, 'defeat_rst_ratelimit', False),
                                     is_syn=False))
        args.append(target)
        safe = target.replace("/", "_").replace(":", "_")
        return self._run(args, self.outdir / f"phase3_ack_{safe}.xml")

    def udp(self, target: str) -> Path:
        cfg = self.cfg
        args = ["-sU"]
        if cfg.pn:
            args.append("-Pn")
        args.extend(["-p", cfg.udp_ports])
        args.extend(_timing_and_rate(cfg.deep,
                                     getattr(cfg, 'defeat_rst_ratelimit', False),
                                     is_syn=False))
        args.append(target)
        safe = target.replace("/", "_").replace(":", "_")
        return self._run(args, self.outdir / f"phase_udp_{safe}.xml")

    def _stealth_sweep(self, scan_flag: str, tag: str,
                       targets: list[str]) -> Path:
        """Full-range sweep with an alternate TCP flag set."""
        cfg = self.cfg
        args = [scan_flag]
        if cfg.pn:
            args.append("-Pn")
        args.extend(cfg.sweep_ports.split())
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

