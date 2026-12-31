#!/usr/bin/env python3
"""Install-command map and the --install-missing installer."""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

TOOLS: dict[str, dict] = {
    "subfinder": {"check": ("bin", "subfinder"), "kind": "go",
                  "install": "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"},
    "shuffledns": {"check": ("bin", "shuffledns"), "kind": "go",
                   "install": "go install github.com/projectdiscovery/shuffledns/cmd/shuffledns@latest"},
    "dnsx": {"check": ("bin", "dnsx"), "kind": "go",
             "install": "go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest"},
    "nuclei": {"check": ("bin", "nuclei"), "kind": "go",
               "install": "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"},
    "vulnx": {"check": ("bin", "vulnx"), "kind": "go",
              "install": "go install github.com/projectdiscovery/vulnx/v2/cmd/vulnx@latest",
              "note": "CVE lookup on discovered tech (cvemap's keyless v2 "
                      "successor); no API key required"},
    "ffuf": {"check": ("bin", "ffuf"), "kind": "go",
             "install": "go install github.com/ffuf/ffuf/v2@latest"},
    "feroxbuster": {"check": ("bin", "feroxbuster"), "kind": "go",
                    "install": "go install github.com/epi052/feroxbuster@latest",
                    "note": "or: apt install feroxbuster (Kali)"},
    "gitleaks": {"check": ("bin", "gitleaks"), "kind": "go",
                 "install": "go install github.com/zricethezav/gitleaks/v8@latest",
                 "note": "module path is zricethezav/gitleaks even though the repo "
                         "moved to gitleaks/gitleaks"},
    "trufflehog": {"check": ("bin", "trufflehog"), "kind": "script",
                   "install": "curl -sSfL https://raw.githubusercontent.com/"
                              "trufflesecurity/trufflehog/main/scripts/install.sh "
                              "| sudo sh -s -- -b /usr/local/bin",
                   "note": "go install fails (replace directives); use the "
                           "official install script instead"},
    "sns": {"check": ("bin", "sns"), "kind": "go",
            "install": "go install github.com/sw33tLie/sns@latest"},
    "shortscan": {"check": ("bin", "shortscan"), "kind": "go",
                  "install": "go install github.com/bitquark/shortscan/cmd/shortscan@latest",
                  "note": "IIS 8.3 shortname enumeration (richer than the sns Y/N "
                          "check); used by iis_recon when a host is tilde-vulnerable"},
    "jsluice": {"check": ("bin", "jsluice"), "kind": "go",
                "install": "go install github.com/BishopFox/jsluice/cmd/jsluice@latest",
                "note": "used by FunnelWeb Phase B (JS URL/secret extraction)"},
    "nomore403": {"check": ("bin", "nomore403"), "kind": "git",
                  "install":
                      "command -v go >/dev/null 2>&1 || "
                      "{ echo 'nomore403: Go toolchain not found; install Go >= 1.24 and re-run'; exit 1; }; "
                      "GOVER=$(go env GOVERSION 2>/dev/null | sed 's/^go//'); "
                      "[ -n \"$GOVER\" ] || { echo 'nomore403: cannot determine Go version (need >= 1.24)'; exit 1; }; "
                      "[ \"$(printf '%s\\n1.24\\n' \"$GOVER\" | sort -V | head -n1)\" = '1.24' ] || "
                      "{ echo \"nomore403 v2.0.1 needs Go >= 1.24 but found $GOVER; upgrade Go and re-run\"; exit 1; }; "
                      "( [ -d ~/tools/nomore403/.git ] "
                      "  || git clone https://github.com/devploit/nomore403 ~/tools/nomore403 ) "
                      "&& ( cd ~/tools/nomore403 "
                      "     && git fetch --tags --force "
                      "     && git checkout -f v2.0.1 "
                      "     && rm -f nomore403 "
                      "     && go build ) "
                      "&& sudo ln -sf ~/tools/nomore403/nomore403 /usr/local/bin/nomore403 "
                      "&& sudo mkdir -p /opt/nomore403 "
                      "&& sudo rm -rf /opt/nomore403/payloads "
                      "&& sudo cp -r ~/tools/nomore403/payloads /opt/nomore403/payloads",
                  "note": "403-bypass tester, nomore403 v2.0.1 (major v1->v2). BUILDS FROM "
                          "SOURCE at the pinned v2.0.1 tag: checks Go >= 1.24 first (v2 "
                          "requires it) and FAILS with an upgrade message if Go is older or "
                          "missing, so a first-time clean install from GitHub either builds "
                          "v2 or tells you exactly why. Removes any existing binary and "
                          "rebuilds ANEW each run, so a stale/old-version build (e.g. a v1.x "
                          "'dev' binary) is never kept. Bump the pin only after re-validating "
                          "the 403 pipeline against the newer release. No sudo for "
                          "clone/build; only the symlink + payload staging need sudo. Also "
                          "copies payloads/ to /opt/nomore403/payloads, a stable path the "
                          "runner searches, so safe-mode verb sanitizing works even when the "
                          "binary is invoked without an adjacent payloads dir (e.g. a prebuilt "
                          "binary on PATH). KEEP the ~/tools/nomore403 folder too. Needs curl "
                          "on PATH for a few techniques."},
    "httpx": {"check": ("bin", "httpx"), "kind": "go",
              "install": "go install github.com/projectdiscovery/httpx/cmd/httpx@latest",
              "note": "fast HTTP prober + tech/CDN fingerprinting (ProjectDiscovery). "
                      "NOTE: this is the PD httpx, not the python httpx lib."},
    "katana": {"check": ("bin", "katana"), "kind": "go",
               "install": "go install github.com/projectdiscovery/katana/cmd/katana@latest",
               "note": "fast crawler; discovers URLs to feed nuclei/403 pool"},
    "gau": {"check": ("bin", "gau"), "kind": "go",
            "install": "go install github.com/lc/gau/v2/cmd/gau@latest",
            "note": "passive historical URL mining (Wayback/CommonCrawl/OTX/URLScan); "
                    "key-free by default"},
    "nmap": {"check": ("bin", "nmap"), "kind": "apt",
             "install": "sudo apt install -y nmap"},
    "cloud-enum": {"check": ("bin", "cloud_enum"), "kind": "apt",
                   "install": "sudo apt install -y cloud-enum",
                   "note": "package is 'cloud-enum' (hyphen); command is "
                           "'cloud_enum' (underscore). Or git clone "
                           "github.com/initstring/cloud_enum"},
    "dnsrecon": {"check": ("bin", "dnsrecon"), "kind": "apt",
                 "install": "sudo apt install -y dnsrecon"},
    "dnstwist": {"check": ("bin", "dnstwist"), "kind": "apt",
                 "install": "sudo apt install -y dnstwist"},
    "ssh-audit": {"check": ("bin", "ssh-audit"), "kind": "apt",
                  "install": "sudo apt install -y ssh-audit"},
    "exiftool": {"check": ("bin", "exiftool"), "kind": "apt",
                 "install": "sudo apt install -y libimage-exiftool-perl"},
    "retire": {"check": ("bin", "retire"), "kind": "npm",
               "install": "sudo npm install -g retire",
               "note": "retire.js (FunnelWeb), needs Node/npm; sudo for the global install"},
    "semgrep": {"check": ("bin", "semgrep"), "kind": "pip", "pip_pkg": "semgrep"},
    "testssl.sh": {"check": ("bin", "testssl.sh"), "kind": "git",
                   "install": "git clone --depth 1 https://github.com/drwetter/testssl.sh /opt/testssl.sh "
                              "&& sudo ln -sf /opt/testssl.sh/testssl.sh /usr/local/bin/testssl.sh",
                   "note": "git clone + symlink into PATH"},
    "serpapi": {"check": ("py", "serpapi"), "kind": "pip",
                "pip_pkg": "serpapi",
                "note": "the code does `from serpapi import search` (the newer "
                        "'serpapi' package), NOT the legacy 'google-search-results' "
                        "(which exposes GoogleSearch). Both import as 'serpapi' and "
                        "shadow each other, so install 'serpapi'. Needed by "
                        "salt + mercurius."},
    "patchright": {"check": ("py", "patchright"), "kind": "pip",
                   "pip_pkg": "patchright", "post": "patchright_browser",
                   "note": "needed by FunnelWeb; the chromium browser is "
                           "installed as a follow-up step"},
    "jsbeautifier": {"check": ("py", "jsbeautifier"), "kind": "pip",
                     "pip_pkg": "jsbeautifier",
                     "note": "FunnelWeb Phase B: beautifies minified JS before scanning"},
    "defusedxml": {"check": ("py", "defusedxml"), "kind": "pip",
                   "pip_pkg": "defusedxml",
                   "note": "hard import in nmap_parser / nessus_import / pipeline "
                           "(XXE-safe XML parsing). Also pinned in requirements.txt; "
                           "listed here so install-missing can repair a broken venv."},
    "dnspython": {"check": ("py", "dns"), "kind": "pip",
                  "pip_pkg": "dnspython",
                  "note": "REQUIRED by dkim (DKIM selector brute-force) and the "
                          "dnstwist NS backfill. Imports as 'dns' but the pip "
                          "package is 'dnspython', this mismatch is why a missing "
                          "'dns' lib keeps dkim at [SKIP]."},
    "requests": {"check": ("py", "requests"), "kind": "pip",
                 "pip_pkg": "requests",
                 "note": "core HTTP lib; gates salt/buckets/snov/trufflehog/"
                         "gitleaks readiness in preflight."},
    "aiohttp": {"check": ("py", "aiohttp"), "kind": "pip",
                "pip_pkg": "aiohttp",
                "note": "REQUIRED by FunnelWeb's async JS/PHP download phase."},
    "aiofiles": {"check": ("py", "aiofiles"), "kind": "pip",
                 "pip_pkg": "aiofiles",
                 "note": "REQUIRED by FunnelWeb's async file writes."},
    "python-magic": {"check": ("py", "magic"), "kind": "pip",
                     "pip_pkg": "python-magic",
                     "note": "FunnelWeb content-type sniffing. Imports as 'magic' "
                             "but the pip package is 'python-magic'; also needs the "
                             "system libmagic (Debian/Kali: apt install libmagic1)."},
}

def _installed(tool: str) -> bool:
    spec = TOOLS.get(tool, {})
    check = spec.get("check")
    if not check:
        return False
    kind, val = check
    if kind == "bin":
        return shutil.which(val) is not None
    if kind == "py":
        import importlib.util
        return importlib.util.find_spec(val) is not None
    if kind == "file":
        return Path(val).is_file()
    return False

def missing_tools() -> list[str]:
    """Names of every mapped tool NOT currently present."""
    return [t for t in TOOLS if not _installed(t)]

def _uv_bin() -> str:
    """Locate the uv binary; fall back to common locations, then bare 'uv'."""
    import shutil as _sh
    found = _sh.which("uv")
    if found:
        return found
    for cand in (Path.home() / ".cargo/bin/uv",
                 Path.home() / ".local/bin/uv",
                 Path("/usr/local/bin/uv")):
        if cand.is_file():
            return str(cand)
    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user:
        try:
            import pwd
            home = Path(pwd.getpwnam(sudo_user).pw_dir)
            for cand in (home / ".cargo/bin/uv", home / ".local/bin/uv"):
                if cand.is_file():
                    return str(cand)
        except (KeyError, ImportError):
            pass
    return "uv"

def install_command(tool: str) -> str:
    spec = TOOLS.get(tool, {})
    if spec.get("kind") == "pip" and spec.get("pip_pkg"):
        return f"{_uv_bin()} pip install {spec['pip_pkg']}"
    return spec.get("install", "")

def tool_note(tool: str) -> str:
    return TOOLS.get(tool, {}).get("note", "")

def _skip_file() -> Path:
    return Path("./.nigredo_skip_tools")

def imbibe_skips() -> set:
    f = _skip_file()
    if f.is_file():
        return {ln.strip() for ln in f.read_text().splitlines() if ln.strip()}
    return set()

def seal_skips(skips: set) -> None:
    try:
        _skip_file().write_text("\n".join(sorted(skips)) + "\n")
    except OSError:
        pass

def _gobin() -> str:
    try:
        out = subprocess.run(["go", "env", "GOPATH"], capture_output=True,
                             text=True, errors="replace", timeout=10)
        gopath = out.stdout.strip()
        if gopath:
            return str(Path(gopath) / "bin")
    except Exception:  # noqa: BLE001
        pass
    home = os.environ.get("HOME", "/root")
    return str(Path(home) / "go" / "bin")

def ensure_go_path_offer() -> None:
    """Offer to add GOPATH/bin to the shell profile if it is not on PATH."""
    gobin = _gobin()
    if gobin in os.environ.get("PATH", "").split(os.pathsep):
        return
    print(f"\n[!] Go tools install to {gobin}, which is NOT on your PATH.")
    print("    Without this, installed Go tools won't be found when you run "
          "them by hand.")
    print("    STRONGLY RECOMMENDED (especially in a container/VM):")
    profile = Path(os.environ.get("HOME", "/root")) / ".bashrc"
    line = f'export PATH="$PATH:{gobin}"'
    try:
        ans = input(f"    Append '{line}' to {profile}? [Y/n]: ").strip().lower()
    except EOFError:
        ans = "n"
    if ans in ("", "y", "yes"):
        try:
            with open(profile, "a") as f:
                f.write(f"\n# added by nigredo --install-missing\n{line}\n")
            print(f"    added to {profile}. Run 'source {profile}' or open a new "
                  f"shell to pick it up.")
        except OSError as e:
            print(f"    could not write {profile}: {e}")
            print(f"    add this line manually: {line}")
    else:
        print(f"    skipped. Add this yourself if Go tools go missing: {line}")

def run_installer(only: list[str] | None = None) -> int:
    """Interactive numbered installer for missing tools."""
    remembered = imbibe_skips()
    miss = [t for t in missing_tools() if (only is None or t in only)]
    miss = [t for t in miss if t not in remembered]

    if not miss:
        print("[install] all mapped tools are present (or previously skipped). "
              "Nothing to do.")
        return 0

    print("\n" + "=" * 64)
    print(" MISSING TOOLS, you should install everything for full coverage")
    print("=" * 64)
    import sys as _sys
    print(f" pip tools install via uv into the active venv")
    print(f" (running python: {_sys.executable})")
    print(" launch nigredo with ./nigredo.sh (it activates the venv) so deps + runtime match")
    for i, t in enumerate(miss, 1):
        note = tool_note(t)
        print(f"  {i:2}. {t:14} {install_command(t)}")
        if note:
            print(f"      ({note})")
    print("\n  Enter 'all' to install everything, or list the NUMBERS to SKIP")
    print("  (comma-separated), e.g. '2,5' to skip #2 and #5.")
    try:
        choice = input("  choice [all]: ").strip().lower()
    except EOFError:
        choice = "all"

    skip_idx = set()
    if choice and choice != "all":
        for part in choice.replace(" ", "").split(","):
            if part.isdigit():
                skip_idx.add(int(part))

    to_install = [t for i, t in enumerate(miss, 1) if i not in skip_idx]
    skipped = [t for i, t in enumerate(miss, 1) if i in skip_idx]

    if skipped:
        remembered.update(skipped)
        seal_skips(remembered)
        print(f"\n[install] remembering skipped: {', '.join(skipped)} "
              f"(won't re-nag; edit .nigredo_skip_tools to reset)")

    installed_go = False
    for t in to_install:
        cmd = install_command(t)
        print(f"\n[install] {t}: {cmd}")
        try:
            subprocess.run(cmd, shell=True, check=False)  # nosec B602
        except Exception as e:  # noqa: BLE001
            print(f"[install] {t} FAILED: {e}")
            note = tool_note(t)
            if note:
                print(f"[install] try: {note}")
            continue
        if TOOLS.get(t, {}).get("kind") == "go":
            installed_go = True
        post = TOOLS.get(t, {}).get("post")
        if post == "patchright_browser":
            pw_cmd = f"{_uv_bin()} run patchright install chromium"
            print(f"[install] {t}: fetching chromium ({pw_cmd})")
            try:
                subprocess.run(pw_cmd, shell=True, check=False)  # nosec B602
            except Exception as e:  # noqa: BLE001
                print(f"[install] chromium fetch failed: {e}, run manually: {pw_cmd}")
            deps_cmd = f"sudo {_uv_bin()} run patchright install-deps chromium"
            print(f"[install] {t}: installing browser system deps ({deps_cmd})")
            try:
                subprocess.run(deps_cmd, shell=True, check=False)  # nosec B602
            except Exception as e:  # noqa: BLE001
                print(f"[install] browser deps failed: {e}, run manually: {deps_cmd}")
        if _installed(t):
            print(f"[install] {t} OK")
        else:
            print(f"[install] {t} still not detected, may need PATH/shell reload")

    if installed_go:
        ensure_go_path_offer()

    print("\n[install] done.")
    return 0
