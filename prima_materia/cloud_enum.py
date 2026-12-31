#!/usr/bin/env python3
"""Runner for cloud_enum active multi-cloud bucket enumeration."""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

def _resolve_script(script: str) -> str | None:
    """Return a runnable path/command for cloud_enum, or None if not found."""
    if script and Path(script).is_file():
        return str(Path(script).resolve())
    if script and shutil.which(script):
        return script
    if shutil.which("cloud_enum"):
        return "cloud_enum"
    return None

def solve_findings(outdir: Path) -> list:
    """Parse cloud_enum's raw output into findings for the workbook."""
    import re as _re
    rows = []
    seen = set()
    files = sorted(list(Path(outdir).glob("cloud_enum_*.log"))
                   + list(Path(outdir).glob("cloud_enum_*.stdout.txt")))
    url_re = _re.compile(r"https?://[^\s'\"]+", _re.I)
    for f in files:
        try:
            text = f.read_text(errors="replace")
        except OSError:
            continue
        text = _re.sub(r"\x1b\[[0-9;]*m", "", text)
        for line in text.splitlines():
            low = line.lower()
            is_hit = (("open" in low or "public" in low or "protected" in low)
                      and ("bucket" in low or "blob" in low or "container" in low
                           or "storage" in low or url_re.search(line)))
            if not is_hit:
                continue
            url_m = url_re.search(line)
            url = url_m.group(0) if url_m else line.strip()
            provider = ("AWS" if "s3" in low or "amazonaws" in low else
                        "Azure" if "azure" in low or "blob" in low or "windows.net" in low else
                        "GCP" if "google" in low or "gcp" in low or "storage.googleapis" in low else
                        "?")
            status = ("OPEN" if "open" in low else
                      "PUBLIC" if "public" in low else
                      "PROTECTED" if "protected" in low else "?")
            key = (provider, url)
            if key in seen:
                continue
            seen.add(key)
            rows.append([provider, status, url])
    return rows

CLOUD_ENUM_DEPTHS = ("quick", "normal", "full")
CLOUD_ENUM_DEPTH_DEFAULT = "quick"

_DEPTH_OVERRIDE_FLAGS = frozenset({"-m", "--mutations", "-b", "--brute",
                                   "-qs", "--quickscan"})

def _basic_mutations_file() -> Path:
    """Path to the bundled curated mutations list."""
    return Path(__file__).with_name("cloud_enum_mutations_basic.txt")

def _seeds_present(harvested, company: str = "") -> bool:
    """True if there is a real seed: a harvested storage name or a company."""
    return bool(harvested) or bool((company or "").strip())

def purify_depth(depth: "str | None") -> str:
    """Normalise a cloud_enum_depth value to a valid depth, else the default."""
    d = (depth or "").strip().lower()
    return d if d in CLOUD_ENUM_DEPTHS else CLOUD_ENUM_DEPTH_DEFAULT

def coagula_command(resolved: str, keywords: list[str], logfile: Path,
                  extra: list[str], depth: str = CLOUD_ENUM_DEPTH_DEFAULT) -> list[str]:
    if resolved.endswith(".py"):
        cmd = [sys.executable, resolved]
    else:
        cmd = [resolved]
    for kw in keywords:
        cmd += ["-k", kw]
    cmd += ["-l", str(logfile)]

    depth = purify_depth(depth)
    if not (_DEPTH_OVERRIDE_FLAGS & set(extra)):
        if depth == "quick":
            cmd += ["-qs"]
        elif depth == "normal":
            mut = str(_basic_mutations_file())
            cmd += ["-m", mut, "-b", mut]

    cmd += list(extra)
    return cmd

def transmute(domain: str, outdir, command_log,
            company: str = "", script: str = "cloud_enum.py",
            extra: list[str] | None = None, dry_run: bool = False,
            depth: str = CLOUD_ENUM_DEPTH_DEFAULT,
            require_seeds: bool = True, time_cap: int = 600) -> Path | None:
    """Run cloud_enum for a domain, saving the raw logfile and stdout."""
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    extra = extra or []
    if (depth or "").strip().lower() not in CLOUD_ENUM_DEPTHS:
        print(f"[cloud_enum] cloud_enum_depth {depth!r} not recognised "
              f"(valid: {', '.join(CLOUD_ENUM_DEPTHS)}), using "
              f"'{CLOUD_ENUM_DEPTH_DEFAULT}'.")
    depth = purify_depth(depth)
    safe = domain.replace("/", "_")

    from .buckets import harvest_storage_hostnames
    harvested = harvest_storage_hostnames(outdir)
    has_company = bool((company or "").strip())
    if require_seeds and not _seeds_present(harvested, company) and not dry_run:
        print("[cloud_enum] no harvested cloud/storage seed names and no company "
              "set; skipping active cloud brute-force so it never runs on nothing "
              "(the bare domain alone would seed it). Set "
              "cloud_enum_require_seeds=false in recon_config.json to run anyway.")
        return None

    keywords: list[str] = [domain]
    base = domain.split(".")[0]
    if base and base != domain:
        keywords.append(base)
    if has_company:
        keywords.append(company)
    keywords.extend(harvested)
    if harvested:
        print(f"[cloud_enum] seeded with {len(harvested)} harvested storage "
              f"name(s) from recon")
    seen, kw = set(), []
    for k in keywords:
        kl = k.strip()
        if kl and kl.lower() not in seen:
            seen.add(kl.lower())
            kw.append(kl)

    logfile = outdir / f"cloud_enum_{safe}.log"
    stdout_file = outdir / f"cloud_enum_{safe}.stdout.txt"

    resolved = _resolve_script(script)
    if resolved is None and not dry_run:
        print(f"[cloud_enum] '{script}' not found on PATH, skipping "
              f"(install initstring/cloud_enum)")
        return None

    cmd = coagula_command(resolved or script, kw, logfile, extra, depth=depth)
    with open(command_log, "a") as log:
        log.write(" ".join(cmd) + f"  > {stdout_file}\n")
    if dry_run:
        print("[dry-run]", " ".join(cmd), ">", stdout_file)
        return None

    print(f"[cloud_enum] brute-forcing cloud storage for keywords: {', '.join(kw)}")
    print(f"[cloud_enum] depth={depth} "
          f"({'quickscan, no mutations' if depth == 'quick' else 'curated ~149 names' if depth == 'normal' else 'stock ~306 fuzz.txt'})")
    _cap_msg = f"hard cap {time_cap}s" if time_cap else "no time cap"
    print(f"[cloud_enum] (active discovery, probes AWS/Azure/GCP endpoints; "
          f"{_cap_msg}, heartbeat so you know it's alive)")
    import threading, time as _time
    try:
        start = _time.time()
        from . import vitals as resources
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, errors="replace",
                                **resources.popen_kwargs())
        captured = []

        def _pump():
            for line in proc.stdout:
                captured.append(line)

        pump = threading.Thread(target=_pump, daemon=True); pump.start()

        beat = 0
        last_lines = 0
        try:
            while proc.poll() is None:
                _time.sleep(5)
                beat += 5
                if time_cap and beat >= time_cap:
                    print(f"[cloud_enum] time cap {time_cap}s reached, stopping "
                          f"(partial results kept; raise cloud_enum_time_cap or "
                          f"set it to 0 to disable).", flush=True)
                    resources.kill_tree(proc)
                    break
                if beat % 780 == 0:
                    mins = beat // 60
                    now_lines = len(captured)
                    rate = now_lines - last_lines
                    last_lines = now_lines
                    moving = f"+{rate}/min" if rate else "no new output this min"
                    print(f"[cloud_enum] still running… {mins}m elapsed | "
                          f"{now_lines} output lines ({moving}) | "
                          f"cap {time_cap}s (Ctrl+C to pause/skip)", flush=True)
        except KeyboardInterrupt:
            resources.kill_tree(proc)
            raise
        finally:
            if proc.poll() is None:
                resources.kill_tree(proc)
            pump.join(timeout=5)
        elapsed = int(_time.time() - start)

        text = "".join(captured)
        stdout_file.write_text(text)
        print(f"[\u2713] cloud_enum done in {elapsed}s:")
        print(f"    logfile -> {logfile}")
        print(f"    stdout  -> {stdout_file}")

        low = text.lower()
        dns_errs = sum(low.count(s) for s in
                       ("could not resolve", "name resolution", "temporary failure",
                        "timed out", "timeout", "connection error", "max retries"))
        found = sum(low.count(s) for s in
                    ("open", "public", "found", "protected"))
        if dns_errs:
            print(f"[cloud_enum] health: {dns_errs} resolution/timeout indicator(s) "
                  f"seen, coverage MAY be incomplete (check network/resolvers).")
        else:
            print(f"[cloud_enum] health: no resolution-error indicators "
                  f"(~{found} positive-hit lines).")
    except Exception as e:  # noqa: BLE001
        stdout_file.write_text(f"cloud_enum error: {e}\n")
        print(f"[cloud_enum] error: {e}")
    return logfile if logfile.exists() else stdout_file
