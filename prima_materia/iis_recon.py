"""IIS-focused recon enrichment."""
from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

IIS_HIGH_VALUE_PATHS = [
    "/web.config", "/web.config.bak", "/web.config.old", "/web.config.txt",
    "/global.asax", "/trace.axd", "/elmah.axd", "/connectionstrings.config",
    "/appsettings.json", "/appsettings.Development.json",
    "/appsettings.Staging.json", "/appsettings.Production.json",
    "/appsettings.Local.json", "/secrets.json", "/WS_FTP.LOG",
    "/_vti_pvt/service.cnf", "/aspnet_client/",
]

IIS_MANUAL_FOLLOWUPS = [
    "web.config read (path traversal / backup / shortname) -> machine keys -> "
    "ViewState RCE via ysoserial.net",
    "bin/ DLL exposure via cookieless session tokens: /(S(X))/b/(S(X))in/<App>.dll "
    "-> decompile (dnSpy/dotPeek) for secrets",
    "reverse-proxy path confusion: /anything/..%2fadmin/ to bypass 403",
    "NTFS auth bypass: /admin::$INDEX_ALLOCATION/admin.php",
    "file-upload: .cer/.htm (HTML XSS), trailing-dot bypass (shell.aspx.)",
    "HTTPAPI 2.0 404 = vhost-bound; brute Host header (ffuf -H 'Host: FUZZ')",
]

IIS_NUCLEI_TAGS = "microsoft,windows,asp,aspx,iis,azure,config,exposure"

# IIS/ASP.NET path-handling detection markers.
NEMESIIS_PATCH_NOTE = (
    "IIS/ASP.NET path-handling: confirm the Dec-2026 patches are applied AND the "
    "app pool recycled/host rebooted - CVE-2026-142748 (NemesIIS, .NET KB5137282 "
    "+ Dec IIS cumulative) and CVE-2026-105519 (Dec-2026 Windows OOB). The probe "
    "only observes URL normalization; it does not confirm patch level.")

def is_iis(server_header: str = "", tech: str = "") -> bool:
    """Does this host look like IIS from its Server header / detected tech?"""
    blob = f"{server_header} {tech}".lower()
    return ("microsoft-iis" in blob or "iis/" in blob
            or "asp.net" in blob or "x-powered-by: asp.net" in blob)

@dataclass
class IISFinding:
    url: str = ""
    internal_ip: str = ""
    fe_server: str = ""
    shortnames: list = field(default_factory=list)
    exposed_paths: list = field(default_factory=list)
    tilde_vulnerable: bool = False
    path_handling: list = field(default_factory=list)

    def rows(self) -> list:
        out = []
        if self.internal_ip or self.fe_server:
            out.append(["IIS Internal Disclosure", self.url,
                        f"internal IP: {self.internal_ip} FEServer: {self.fe_server}"])
        for sn in self.shortnames:
            out.append(["IIS Shortname", self.url, sn])
        for p in self.exposed_paths:
            out.append(["IIS Exposed Path", self.url, p])
        for obs in self.path_handling:
            out.append(["IIS Path-Handling Indicator", self.url, obs])
        return out

def check_internal_ip_disclosure(url: str, command_log: Path, proxy: str = "",
                                 timeout: int = 10, dry_run: bool = False) -> tuple[str, str]:
    """Probe for an internal IP and FEServer leak, returning (internal_ip, fe_server)."""
    cmd = ["curl", "-s", "-k", "-I", "--http1.0", "--max-time", str(timeout)]
    if proxy:
        cmd += ["-x", proxy]
    cmd.append(url)
    with open(command_log, "a") as log:
        log.write(" ".join(cmd) + "   # IIS internal-IP disclosure\n")
    if dry_run:
        return ("", "")
    internal_ip, fe_server = "", ""
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout + 5)
        for line in (res.stdout or "").splitlines():
            low = line.lower()
            if low.startswith("location:"):
                loc = line.split(":", 1)[1].strip()
                import re
                m = re.search(r"(?:10\.\d+|172\.(?:1[6-9]|2\d|3[01])|192\.168)\."
                              r"\d+\.\d+", loc)
                if m:
                    internal_ip = m.group(0)
            elif low.startswith("x-feserver:"):
                fe_server = line.split(":", 1)[1].strip()
    except (subprocess.TimeoutExpired, OSError):
        pass
    return (internal_ip, fe_server)

def run_shortscan(url: str, outdir: Path, command_log: Path, proxy: str = "",
                  dry_run: bool = False) -> list[str]:
    """Extract 8.3 short names with shortscan if present. Returns shortnames."""
    if shutil.which("shortscan") is None:
        return []
    safe = url.split("://", 1)[-1].split("/")[0].replace(":", "_")
    out_txt = outdir / f"shortscan_{safe}.txt"
    cmd = ["shortscan", url, "-F", "-p", "1"]
    if proxy:
        cmd += ["-x", proxy]
    with open(command_log, "a") as log:
        log.write(" ".join(cmd) + f"  > {out_txt}\n")
    if dry_run:
        return []
    names = []
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=600)
        out_txt.write_text((res.stdout or "") + (res.stderr or ""))
        for line in (res.stdout or "").splitlines():
            s = line.strip()
            if s.startswith("File:") or s.startswith("Dir:"):
                names.append(s.split(":", 1)[1].strip())
    except (subprocess.TimeoutExpired, OSError):
        pass
    return names

def check_high_value_paths(url: str, command_log: Path, proxy: str = "",
                          timeout: int = 8, dry_run: bool = False) -> list[str]:
    """Probe the curated IIS/.NET high-value endpoints. Returns 'PATH [status]' strings."""
    base = url.rstrip("/")
    exposed = []
    for path in IIS_HIGH_VALUE_PATHS:
        full = base + path
        cmd = ["curl", "-s", "-k", "-o", "/dev/null", "-w", "%{http_code}",
               "-X", "GET", "--max-time", str(timeout)]
        if proxy:
            cmd += ["-x", proxy]
        cmd.append(full)
        if dry_run:
            continue
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout + 3)
            code = (res.stdout or "").strip()
            if code and code not in ("404", "000"):
                exposed.append(f"{path} [{code}]")
        except (subprocess.TimeoutExpired, OSError):
            continue
    if not dry_run:
        with open(command_log, "a") as log:
            log.write(f"# IIS high-value path check on {url} "
                      f"({len(exposed)} responded)\n")
    return exposed

def check_pathhandling_indicators(url: str, command_log: Path, proxy: str = "",
                                  timeout: int = 8, dry_run: bool = False) -> list[str]:
    """Detection-only probe for IIS/ASP.NET path-handling flaws. Returns observations."""
    base = url.rstrip("/")
    probes = [("triple-dot segment '/.../'", base + "/.../"),
              ("cookieless-session segment '/(S(x))/'", base + "/(S(nigredorecon))/")]
    obs: list[str] = []
    for label, full in probes:
        cmd = ["curl", "-s", "-k", "-o", "/dev/null", "-w", "%{http_code}",
               "-X", "GET", "--max-time", str(timeout)]
        if proxy:
            cmd += ["-x", proxy]
        cmd.append(full)
        if dry_run:
            continue
        try:
            res = subprocess.run(cmd, capture_output=True, text=True,
                                 errors="replace", timeout=timeout + 3)
            code = (res.stdout or "").strip()
        except (subprocess.TimeoutExpired, OSError):
            continue
        if code and code != "000":
            obs.append(f"{label} -> HTTP {code}")
    if not dry_run:
        with open(command_log, "a") as log:
            log.write(f"# IIS path-handling detection probe on {url} "
                      f"(benign '/.../' + cookieless markers; no exploitation)\n")
    return obs

def transmute(url: str, outdir: Path, command_log: Path, tilde_vulnerable: bool = False,
            server_header: str = "", tech: str = "", proxy: str = "",
            dry_run: bool = False) -> IISFinding | None:
    """Run the IIS recon suite against one URL. Returns an IISFinding or None."""
    if not is_iis(server_header, tech):
        return None
    print(f"[iis] {url}: IIS detected, running recon suite")
    finding = IISFinding(url=url, tilde_vulnerable=tilde_vulnerable)

    ip, fe = check_internal_ip_disclosure(url, command_log, proxy=proxy, dry_run=dry_run)
    finding.internal_ip, finding.fe_server = ip, fe
    if ip or fe:
        print(f"[iis] {url}: internal disclosure, IP:{ip or '-'} FEServer:{fe or '-'}")

    if tilde_vulnerable:
        finding.shortnames = run_shortscan(url, outdir, command_log, proxy=proxy,
                                          dry_run=dry_run)
        if finding.shortnames:
            print(f"[iis] {url}: {len(finding.shortnames)} shortname(s) via shortscan")

    finding.exposed_paths = check_high_value_paths(url, command_log, proxy=proxy,
                                                  dry_run=dry_run)
    if finding.exposed_paths:
        print(f"[iis] {url}: {len(finding.exposed_paths)} high-value path(s) responded")

    finding.path_handling = check_pathhandling_indicators(
        url, command_log, proxy=proxy, dry_run=dry_run)
    if finding.path_handling:
        print(f"[iis] {url}: path-handling observed (confirm Dec-2026 patches: "
              f"CVE-2026-142748 / CVE-2026-105519)")
        finding.path_handling.append(NEMESIIS_PATCH_NOTE)

    return finding
