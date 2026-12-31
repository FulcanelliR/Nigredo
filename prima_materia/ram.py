"""RAM (ReSpray Automation Module): run the external RAM Go binary.

RAM is fully flag-driven (no stdin) and sprays Microsoft or Okta. Nigredo feeds
it the harvested, domain-filtered email list and the generated spray password
list, points -outdir/-logdir at the engagement folder (where the workbook
imports the results), and paces it conservatively to avoid lockouts. The binary
is NOT bundled: install it from the RAM repo (go build) so that `ram`/`RAM.exe`
is on PATH or at the tool root. RAM has no Google module (PartyOn handles Google).
"""
from __future__ import annotations

import glob
import shutil
import subprocess
from pathlib import Path

# provider (from provider_detect / operator) -> RAM -m module
_PROVIDER_MODULE = {"microsoft": "microsoft", "entra": "microsoft", "okta": "okta"}


def _resolve_binary(name: str = "ram"):
    for cand in (name, "RAM", "ram", "RAM.exe", "ram.exe"):
        if shutil.which(cand):
            return cand
        if Path(cand).is_file():
            return str(Path(cand).resolve())
    return None


def _module_for(provider: str) -> str:
    return _PROVIDER_MODULE.get((provider or "").strip().lower(), "")


def _assemble_emails(outdir: Path, domain: str) -> Path:
    """Domain-filtered email list for RAM (-uf). Reuses spray_emails.txt if it
    is already there, else builds it from the snov / valid-username sources."""
    outdir = Path(outdir)
    existing = outdir / "spray_emails.txt"
    if existing.is_file() and existing.stat().st_size:
        return existing
    dom = (domain or "").strip().lstrip("@").lower()
    emails = set()
    for pat in ("snov_*.emails.txt", "*_valid_usernames.txt", "linkthief_*_emails.txt"):
        for f in glob.glob(str(outdir / pat)):
            try:
                for ln in Path(f).read_text(errors="replace").splitlines():
                    e = ln.strip().lower()
                    if "@" in e and (not dom or e.endswith("@" + dom)):
                        emails.add(e)
            except OSError:
                continue
    existing.write_text("\n".join(sorted(emails)) + ("\n" if emails else ""), encoding="utf-8")
    return existing


def _ensure_passwords(outdir: Path, domain: str) -> Path:
    """Spray password list for RAM (-pf); generate it if not already present."""
    outdir = Path(outdir)
    pf = outdir / "ram_passwords.txt"
    if pf.is_file() and pf.stat().st_size:
        return pf
    try:
        from . import spray_wordlist
        spray_wordlist.write_spray_passwords(outdir, domain)
    except Exception:  # noqa: BLE001
        pf.write_text("Password1\nPassword123\n")
    return pf


def build_cmd(domain, outdir, module, uf, pf, proxy=None, lockout=None,
              wait_min=None, rate=None, pause=None, binary="ram") -> list:
    """Assemble the RAM command line (separated out so it can be unit-tested)."""
    outdir = Path(outdir)
    cmd = [binary, "-m", module, "-t", "spray", "-d", domain,
           "-uf", str(uf), "-pf", str(pf),
           "-outdir", str(outdir), "-logdir", str(outdir / "logs"),
           "-c", str(lockout if lockout is not None else 1),
           "-l", str(wait_min if wait_min is not None else 15),
           "-rate", str(rate if rate is not None else 10),
           "-pause", str(pause if pause is not None else 0.25)]
    if proxy:
        cmd += ["-proxy", proxy]
    return cmd


def transmute(domain, outdir, command_log, provider="auto", proxy=None,
              dry_run=False, lockout=None, wait_min=None, rate=None,
              pause=None, binary="ram"):
    """Run a RAM spray for a domain/provider. Returns the results dir, or None."""
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)

    prov = (provider or "auto").strip().lower()
    if prov in ("auto", "unknown", ""):
        try:
            from . import augury as provider_detect
            prov = provider_detect.detect_provider(domain).get("provider", "")
        except Exception as e:  # noqa: BLE001
            print(f"[ram] provider auto-detect failed: {e}")
            prov = ""
    module = _module_for(prov)
    if not module:
        print(f"[ram] provider '{prov or 'unknown'}' is not sprayable by RAM "
              f"(microsoft/okta only); skipping")
        return None

    binpath = _resolve_binary(binary)
    if binpath is None and not dry_run:
        print("[ram] RAM binary not found on PATH or at the tool root; install "
              "it from the RAM repo (go build). Skipping.")
        return None

    uf = _assemble_emails(outdir, domain)
    pf = _ensure_passwords(outdir, domain)
    if not uf.is_file() or uf.stat().st_size == 0:
        print("[ram] no target emails assembled; skipping spray")
        return None

    cmd = build_cmd(domain, outdir, module, uf, pf, proxy=proxy, lockout=lockout,
                    wait_min=wait_min, rate=rate, pause=pause,
                    binary=binpath or binary)

    with open(command_log, "a") as log:
        log.write(" ".join(cmd) + f"  (RAM spray, module={module})\n")
    if dry_run:
        print("[dry-run]", " ".join(cmd))
        return None
    if not proxy:
        print("[ram] WARNING: no proxy set; spraying from one source IP is noisy "
              "and easily blocked/attributed. Consider -proxy.")

    print(f"[ram] spraying {domain} via module '{module}' "
          f"(lockout c={cmd[cmd.index('-c') + 1]}, wait l={cmd[cmd.index('-l') + 1]}m)")
    try:
        subprocess.run(cmd, cwd=str(outdir), timeout=24 * 3600)
    except Exception as e:  # noqa: BLE001
        print(f"[ram] run failed: {e}")
        return None
    return outdir
