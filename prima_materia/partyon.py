#!/usr/bin/env python3
"""PartyOn breach/credential lookup: run the external PartyOn.py script."""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

def _resolve_script(script: str) -> str | None:
    if shutil.which(script):
        return script
    if Path(script).is_file():
        return str(Path(script).resolve())
    if shutil.which("PartyOn.py"):
        return "PartyOn.py"
    return None


def _first_email(outdir) -> str:
    """A real harvested email for the realm check, if one is on disk."""
    import glob as _g
    outdir = Path(outdir)
    cands = [outdir / "spray_emails.txt"]
    for pat in ("snov_*.emails.txt", "*_valid_usernames.txt"):
        cands += [Path(f) for f in _g.glob(str(outdir / pat))]
    for p in cands:
        try:
            for ln in p.read_text(errors="replace").splitlines():
                ln = ln.strip()
                if "@" in ln:
                    return ln
        except OSError:
            continue
    return ""


def _resolve_provider(outdir, domain) -> str:
    """PartyOn --target: the operator's choice, or passive auto-detect when the
    choice is 'auto'/'unknown'/blank. Returns microsoft|entra|google|okta."""
    from .aspect import answer as _rm_answer
    choice = str(_rm_answer("partyon_target", "auto") or "auto").strip().lower()
    if choice in ("microsoft", "entra", "google", "okta"):
        return choice
    try:
        from . import augury as provider_detect
        sample = _first_email(outdir) or f"user@{domain}"
        res = provider_detect.detect_provider(domain, sample)
        prov = res.get("provider", "unknown")
        print(f"[partyon] provider auto-detect -> {prov} "
              f"({res.get('via', '')}: {res.get('detail', '')})")
        if prov in ("microsoft", "entra", "google", "okta"):
            return prov
    except Exception as e:  # noqa: BLE001
        print(f"[partyon] provider auto-detect failed: {e}")
    print("[partyon] provider unresolved; defaulting --target microsoft")
    return "microsoft"


def _prompt_domain(primary: str) -> str:
    from .aspect import is_unattended, answer
    if is_unattended():
        return answer("partyon_domain", primary) or primary
    if not primary:
        try:
            return input("  PartyOn target domain: ").strip()
        except EOFError:
            return ""
    try:
        ans = input(f"  Use '{primary}' for PartyOn? [Y/n]: ").strip().lower()
    except EOFError:
        return primary
    if ans in ("", "y", "yes"):
        return primary
    try:
        return input("  Enter the domain to use: ").strip()
    except EOFError:
        return ""

def _prompt_proxy() -> str:
    from .aspect import is_unattended, answer, stash
    cached = answer("partyon_proxy", "")
    if cached:
        return cached
    if is_unattended():
        return ""
    try:
        val = input("  Proxy URL for PartyOn (--url, required): ").strip()
    except EOFError:
        return ""
    if val:
        stash("partyon_proxy", val)
    return val

def _prompt_seconds(minimum: int = 3) -> int:
    from .aspect import is_unattended, answer, stash
    cached = answer("partyon_seconds", None)
    if cached is not None:
        try:
            return max(int(cached), minimum)
        except (ValueError, TypeError):
            return minimum
    if is_unattended():
        return minimum
    while True:
        try:
            raw = input(f"  Delay in seconds (-s, min {minimum}): ").strip()
        except EOFError:
            return minimum
        try:
            val = int(raw)
        except ValueError:
            print(f"    enter a whole number >= {minimum}")
            continue
        if val < minimum:
            print(f"    minimum is {minimum} seconds")
            continue
        stash("partyon_seconds", val)
        return val

def transmute(domain, outdir, command_log, primary_domain="",
            script="PartyOn.py", api_key="", config_path=None,
            ledger=None, dry_run=False, confirm_domain=True, spray=None,
            proxy=None, seconds=None):
    """Run PartyOn for a domain. Returns the raw output path, or None."""
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)

    resolved = _resolve_script(script)
    if resolved is None and not dry_run:
        print(f"[partyon] '{script}' not found on PATH or as a file, skipping")
        return None

    from .aspect import answer as _rm_answer
    api_key = api_key or os.getenv("DEHASHED_API_KEY", "") or _rm_answer("dehashed_api_key", "")
    if not api_key and not dry_run:
        from .aspect import is_unattended
        print("[partyon] no DeHashed API key set (dehashed_api_key / "
              "DEHASHED_API_KEY).")
        if is_unattended():
            print("[partyon] unattended + no key, skipping PartyOn")
            return None
        try:
            entered = input("  Enter DeHashed API key now (blank to skip PartyOn): ").strip()
        except EOFError:
            entered = ""
        if not entered:
            print("[partyon] no key provided, skipping")
            return None
        api_key = entered
        if config_path:
            try:
                save = input("  Save this key to the config for next time? [Y/n]: ").strip().lower()
            except EOFError:
                save = "n"
            if save in ("", "y", "yes"):
                _save_key_to_config(config_path, entered)
                print(f"  saved to {config_path}")

    if spray is None:
        spray = bool(_rm_answer("partyon_spray", False))

    if dry_run or not confirm_domain:
        target = domain
    else:
        target = _prompt_domain(domain)
    if not target:
        print("[partyon] no domain, skipping")
        return None
    proxy_val, seconds_val = "", 3
    if spray:
        if proxy is not None:
            proxy_val = proxy if not dry_run else "<proxy>"
        else:
            proxy_val = _prompt_proxy() if not dry_run else "<proxy>"
        if seconds is not None:
            try:
                seconds_val = max(int(seconds), 3)
            except (TypeError, ValueError):
                seconds_val = 3
        else:
            seconds_val = _prompt_seconds() if not dry_run else 3
    proxy, seconds = proxy_val, seconds_val
    print(f"[partyon] mode: {'FULL harvest + credential spray' if spray else 'DeHashed results only (no spray)'}")

    safe = target.replace("/", "_")
    stdout_file = outdir / f"partyon_{safe}.stdout.txt"

    ptarget = _resolve_provider(outdir, target)
    if resolved and resolved.endswith(".py"):
        import sys
        cmd = [sys.executable, resolved]
    else:
        cmd = [resolved or script]
    # --target/--yes skip the target and cost prompts; --outdir makes the
    # result files land in the engagement folder where the workbook imports them.
    cmd += [target, "--target", ptarget, "--outdir", str(outdir), "--yes"]
    if spray and proxy:
        cmd += ["--url", proxy]
    cmd += ["-v", "-s", str(seconds)]

    with open(command_log, "a") as log:
        log.write(" ".join(cmd) + f"  > {stdout_file}  (DEHASHED_API_KEY via env)\n")
    if dry_run:
        print("[dry-run]", " ".join(cmd), ">", stdout_file)
        return None

    env = dict(os.environ)
    if api_key:
        env["DEHASHED_API_KEY"] = api_key

    _via = f"via proxy (delay {seconds}s)" if (spray and proxy) else "(no proxy)"
    print(f"[partyon] running against {target} {_via}")
    if ledger is not None and not ledger.gate("dehashed", 1):
        print(f"[partyon] dehashed budget reached (held by policy); skipping lookup for {target}")
        return None
    try:
        # target + cost prompts are skipped by --target/--yes; the only always-on
        # prompt left is the audit gate ("Press ENTER to fire / 'no' to abort").
        # Fire it when spraying; abort it when we only want the DeHashed harvest.
        stdin_feed = "\n" if spray else "no\n"
        res = subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                             env=env, cwd=str(outdir), input=stdin_feed, timeout=3600)
        stdout_file.write_text((res.stdout or "") + (res.stderr or ""), encoding="utf-8")
        print(f"[\u2713] partyon raw output -> {stdout_file}")
        if ledger is not None:
            try:
                ledger.record("dehashed", 1, kind="estimated",
                              note=f"PartyOn/DeHashed lookup / {target}")
            except Exception as e:  # noqa: BLE001
                print(f"[partyon] {e}")
    except subprocess.TimeoutExpired:
        stdout_file.write_text("partyon timed out after 3600s\n")
        print("[partyon] timed out (60m)")
    except Exception as e:  # noqa: BLE001
        stdout_file.write_text(f"partyon error: {e}\n")
        print(f"[partyon] error: {e}")
    return stdout_file if stdout_file.exists() else None

def _save_key_to_config(config_path, key):
    """Persist the DeHashed key into the JSON config file."""
    import json
    try:
        p = Path(config_path)
        cfg = json.loads(p.read_text()) if p.exists() else {}
        cfg["dehashed_api_key"] = key
        p.write_text(json.dumps(cfg, indent=2))
    except Exception as e:  # noqa: BLE001
        print(f"  [partyon] could not save key to config: {e}")
