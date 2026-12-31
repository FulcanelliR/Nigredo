"""Campaign launcher: prepare and run several client engagements at once."""
from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

from .recipe import imbibe_domains
from .chronicle import get_logger
from . import vitals as resources

log = get_logger("campaign")

TARGETS_NAME = "targets.txt"
CAMPAIGN_MARKER = ".campaign"
_STAMP = "%Y-%m-%d %H:%M:%S"

def _client_dir(results_root: Path, client: str) -> Path:
    return results_root / client

def _client_lock_path(results_root: Path, client: str) -> Path:
    return _client_dir(results_root, client) / ".campaign.lock"

def _pid_alive(pid: int) -> bool:
    """True if a process with this PID currently exists."""
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True

def _targets_path(results_root: Path, client: str) -> Path:
    return _client_dir(results_root, client) / TARGETS_NAME

def _ready_targets(results_root: Path, client: str) -> list[str] | None:
    """Return the parsed targets for a client, or None if not ready."""
    tpath = _targets_path(results_root, client)
    if not tpath.is_file():
        return None
    try:
        domains = imbibe_domains(tpath)
    except OSError as e:
        log.warning("could not read %s: %s", tpath, e)
        return None
    return domains or None

def _ready_domains(results_root: Path, client: str) -> list[str] | None:
    """Return the client's recon domains (domains.txt), or None if none set."""
    dpath = _client_dir(results_root, client) / "domains.txt"
    if not dpath.is_file():
        return None
    try:
        doms = imbibe_domains(dpath)
    except OSError as e:
        log.warning("could not read %s: %s", dpath, e)
        return None
    return doms or None

def _ready_scope(results_root: Path, client: str) -> list[str] | None:
    """Recon scope for this client: the recon domains (domains.txt) only."""
    return _ready_domains(results_root, client)

def _discover_clients(results_root: Path) -> list[str]:
    """Every campaign-managed client folder under the results root."""
    if not results_root.is_dir():
        return []
    return sorted(
        p.name for p in results_root.iterdir()
        if p.is_dir() and (p / CAMPAIGN_MARKER).exists()
    )

def cmd_campaign_configure(args) -> int:
    """Per-client setup cycle, running the interview for each client."""
    from .recipe import ReconConfig
    from .colloquy import run_interview
    results_root = Path(ReconConfig.load(args.recon_config).output_dir
                        if Path(args.recon_config).exists() else "results")

    clients = args.clients or [c for c in _discover_clients(results_root)
                               if _ready_scope(results_root, c)]
    if not clients:
        print(f"[campaign] no ready clients under {results_root}. "
              f"Run 'campaign init' and fill in targets first.")
        return 2

    mode = getattr(args, "mode", None)
    if mode not in ("same", "each"):
        try:
            ans = input(f"[campaign] {len(clients)} clients. Configure "
                        f"[s]ame settings for all, or [e]ach individually? "
                        f"[s/e] ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print("\n[campaign] cancelled.")
            return 1
        mode = "each" if ans.startswith("e") else "same"

    if mode == "same":
        lead = clients[0]
        cfg, cpath = _client_config(results_root, lead, args.recon_config)
        print(f"[campaign] configuring shared settings (via {lead})…")
        run_interview(cfg=cfg, domains=_ready_scope(results_root, lead),
                      config_path=str(cpath))
        shared = ReconConfig.load(cpath)
        for c in clients:
            cfg_c, cpath_c = _client_config(results_root, c, args.recon_config)
            shared.engagement_name = c
            shared.domains_file = str(results_root / c / "domains.txt")
            shared.dump(cpath_c, redact_env_secrets=True)
        print(f"[campaign] applied shared settings to {len(clients)} clients.")
    else:
        _API_KEY_FIELDS = ("serpapi_key", "snov_client_id", "snov_client_secret",
                           "grayhat_api_key", "shodan_api_key", "github_token",
                           "dehashed_api_key")
        carried: dict[str, str] = {}
        for c in clients:
            cfg, cpath = _client_config(results_root, c, args.recon_config)
            if carried:
                for k, v in carried.items():
                    setattr(cfg, k, v)
                cfg.dump(cpath, redact_env_secrets=True)
            print(f"\n[campaign] === configuring {c} ===")
            run_interview(cfg=cfg, domains=_ready_scope(results_root, c),
                          config_path=str(cpath))
            fresh = ReconConfig.load(cpath)
            for k in _API_KEY_FIELDS:
                v = getattr(fresh, k, "")
                if v and k not in carried:
                    carried[k] = v
        print(f"[campaign] configured {len(clients)} clients individually.")
        if carried:
            print(f"[campaign] shared {len(carried)} API key(s) across all clients.")

    print("[campaign] all set. Launch with: campaign run "
          f"{' '.join(clients)}   (or --all)")
    return 0

def _client_config(results_root: Path, client: str, base_config: str):
    """Load-or-seed a client's own recon_config.json; return (ReconConfig, path)."""
    from .recipe import ReconConfig
    cdir = _client_dir(results_root, client)
    cdir.mkdir(parents=True, exist_ok=True)
    cpath = cdir / "recon_config.json"
    if cpath.exists():
        cfg = ReconConfig.load(cpath)
    elif base_config and Path(base_config).exists():
        cfg = ReconConfig.load(base_config)
    else:
        cfg = ReconConfig()
    cfg.engagement_name = client
    cfg.domains_file = str(cdir / "domains.txt")
    cfg.dump(cpath, redact_env_secrets=True)
    return cfg, cpath

def cmd_campaign_init(args) -> int:
    from .recipe import ReconConfig
    results_root = Path(ReconConfig.load(args.recon_config).output_dir
                        if Path(args.recon_config).exists() else "results")
    results_root.mkdir(parents=True, exist_ok=True)

    clients = list(args.clients or [])
    client_domains: dict[str, list[str]] = {}
    client_nessus: dict[str, str] = {}
    if not clients:
        print("[campaign] Enter each client, then its domain(s).")
        print("           Client name blank = done. Domains one per line, "
              "blank = next client.")
        while True:
            try:
                name = input("\n  client name> ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                break
            if not name:
                break
            doms: list[str] = []
            while True:
                try:
                    d = input(f"    domain for {name} (e.g. example.com, "
                              f"blank = done)> ").strip()
                except (EOFError, KeyboardInterrupt):
                    print()
                    break
                if not d:
                    break
                doms.append(d.rstrip(".").lower())
            clients.append(name)
            client_domains[name] = doms
            try:
                npath = input(f"    Nessus folder for {name} "
                              f"(blank = none)> ").strip()
            except (EOFError, KeyboardInterrupt):
                npath = ""
            client_nessus[name] = npath
        if not clients:
            print("[campaign] no client names given, nothing to initialize.")
            return 2
    args.clients = clients

    made, existed = [], []
    for client in clients:
        client = client.strip().rstrip(".").lower()
        if not client:
            continue
        cdir = _client_dir(results_root, client)
        tpath = cdir / TARGETS_NAME
        dpath = cdir / "domains.txt"
        cdir.mkdir(parents=True, exist_ok=True)
        (cdir / CAMPAIGN_MARKER).write_text(
            f"created {time.strftime(_STAMP)}\n")
        if tpath.exists():
            existed.append(client)
        else:
            tpath.write_text(
                "# Active-scan scope: one target per line (host, IP, or CIDR).\n"
                "# This is what nmap/nuclei/ffuf/feroxbuster hit. SEPARATE from\n"
                "# domains.txt (recon). '#' comments ignored. REQUIRED: a client\n"
                "# with an empty targets.txt is skipped at run (recon-only is off).\n")
            made.append(client)
        doms = client_domains.get(client, [])
        if doms:
            dpath.write_text("\n".join(doms) + "\n")
        elif not dpath.exists():
            dpath.write_text(client + "\n")
        _client_config(results_root, client, args.recon_config)
        src = (client_nessus.get(client) or "").strip()
        if src:
            srcdir = Path(src).expanduser()
            if srcdir.is_dir():
                nfiles = sorted(p for p in srcdir.iterdir()
                                if p.is_file() and p.suffix.lower() == ".nessus")
                if nfiles:
                    import shutil as _sh
                    for p in nfiles:
                        try:
                            _sh.copy2(p, cdir / p.name)
                        except OSError as e:
                            print(f"[campaign] {client}: could not copy {p.name}: {e}")
                    print(f"[campaign] {client}: copied {len(nfiles)} "
                          f".nessus file(s) into {cdir}")
                else:
                    print(f"[campaign] {client}: no .nessus files in {srcdir}")
            else:
                print(f"[campaign] {client}: not a directory: {srcdir}")

    if made:
        print(f"[campaign] prepared {len(made)} client folder(s): "
              f"{', '.join(made)}")
    if existed:
        print(f"[campaign] already existed (left as-is): {', '.join(existed)}")
    print(f"\nNext: fill in each client's {TARGETS_NAME} (scan scope) and "
          f"domains.txt (recon scope) under\n{results_root}/<client>/ as needed, "
          f"then run them by name:\n"
          f"    python -m prima_materia campaign run {' '.join(args.clients)}\n"
          f"(or 'campaign run --all' to run every ready client at once)\n")
    return 0

def _phase0_in_progress(results_root: Path, client: str) -> bool:
    """True if phase 0 is running for this client."""
    f = _client_dir(results_root, client) / "phase0_state.json"
    try:
        import json
        d = json.loads(f.read_text())
        return isinstance(d, dict) and not d.get("completed", False)
    except (ValueError, OSError):
        return False

def _state_of(results_root: Path, client: str) -> str:
    """ready | not-ready | done | running (best-effort, from files on disk)."""
    cdir = _client_dir(results_root, client)
    if _is_completed(results_root, client):
        return "done"
    if (cdir / "recon_state.json").exists():
        return "running/partial"
    if _phase0_in_progress(results_root, client):
        return "running (scan)"
    if not _ready_scope(results_root, client):
        return "not-ready"
    if not _ready_targets(results_root, client):
        return "no targets"
    return "ready"

def _lock_pid(results_root: Path, client: str) -> int:
    """The live PID recorded in a client's .campaign.lock, or 0 if none/unreadable."""
    try:
        return int((_client_lock_path(results_root, client).read_text().strip() or "0"))
    except (OSError, ValueError):
        return 0

def cmd_campaign_cancel(args) -> int:
    """Stop one or more named client's run without touching the others."""
    from .recipe import ReconConfig
    from . import vitals as resources
    results_root = Path(ReconConfig.load(args.recon_config).output_dir
                        if Path(args.recon_config).exists() else "results")
    clients = list(args.clients or [])
    if not clients:
        print("[campaign] name the client(s) to cancel, e.g. "
              "`campaign cancel acme`. ('campaign status' lists them.)")
        return 2
    graceful = getattr(args, "graceful", False)
    gtimeout = getattr(args, "graceful_timeout", 120)
    cancelled, not_running = [], []
    for c in clients:
        pid = _lock_pid(results_root, c)
        if pid and _pid_alive(pid):
            if graceful:
                import signal as _sig
                print(f"[campaign] gracefully stopping {c} (PID {pid}): SIGTERM, "
                      f"letting it save state + build a partial report "
                      f"(up to {gtimeout}s)…")
                try:
                    os.kill(pid, _sig.SIGTERM)
                except OSError as e:
                    print(f"[campaign] {c}: SIGTERM failed ({e}); hard-killing instead.")
                    resources.kill_pid_tree(pid)
                deadline = time.time() + gtimeout
                while time.time() < deadline and _pid_alive(pid):
                    time.sleep(1)
                if _pid_alive(pid):
                    print(f"[campaign] {c}: still running after {gtimeout}s; hard-killing.")
                    resources.kill_pid_tree(pid)
                else:
                    print(f"[campaign] {c}: stopped gracefully "
                          f"(partial report in results/{c}/).")
            else:
                print(f"[campaign] cancelling {c} (PID {pid}) and its tool subprocesses…")
                resources.kill_pid_tree(pid)
            try:
                _client_lock_path(results_root, c).unlink()
            except OSError:
                pass
            cancelled.append(c)
        else:
            if pid and not _pid_alive(pid):
                try:
                    _client_lock_path(results_root, c).unlink()
                except OSError:
                    pass
            not_running.append(c)
    if cancelled:
        print(f"[campaign] cancelled {len(cancelled)}: {', '.join(cancelled)}. "
              f"Other clients keep running; re-run later to resume a cancelled one.")
    if not_running:
        print(f"[campaign] not running (nothing to cancel): {', '.join(not_running)}")
    return 0 if cancelled else 1

def cmd_campaign_skip(args) -> int:
    """Tell one running client to skip its current tool and continue its run."""
    import signal as _signal
    from .recipe import ReconConfig
    results_root = Path(ReconConfig.load(args.recon_config).output_dir
                        if Path(args.recon_config).exists() else "results")
    clients = list(args.clients or [])
    if not clients:
        print("[campaign] name the client whose current tool to skip, e.g. "
              "`campaign skip acme`.")
        return 2
    sent, not_running = [], []
    for c in clients:
        pid = _lock_pid(results_root, c)
        if pid and _pid_alive(pid):
            try:
                os.kill(pid, _signal.SIGINT)
                sent.append(c)
                print(f"[campaign] {c} (PID {pid}): skip-current-tool signal sent; "
                      f"the run continues with the next tool.")
            except OSError as e:
                print(f"[campaign] {c}: could not signal PID {pid}: {e}")
                not_running.append(c)
        else:
            not_running.append(c)
    if not_running:
        print(f"[campaign] not running (nothing to skip): {', '.join(not_running)}")
    return 0 if sent else 1

def cmd_campaign_status(args) -> int:
    from .recipe import ReconConfig
    results_root = Path(ReconConfig.load(args.recon_config).output_dir
                        if Path(args.recon_config).exists() else "results")
    clients = _discover_clients(results_root)
    if not clients:
        print(f"[campaign] no campaign clients under {results_root}. "
              f"Run 'campaign init <client> ...' first.")
        return 0
    print(f"[campaign] {len(clients)} client(s) under {results_root}:\n")
    for c in clients:
        state = _state_of(results_root, c)
        tgts = _ready_targets(results_root, c)
        n = len(tgts) if tgts else 0
        print(f"  {c:<28} {state:<16} {n} target(s)")
    return 0

DONE_MARKER = ".campaign_complete"

def _is_completed(results_root: Path, client: str) -> bool:
    """True if the client has a done-marker or a final report."""
    cdir = _client_dir(results_root, client)
    return (cdir / DONE_MARKER).exists() or (cdir / "final_report.xlsx").exists()

def _has_partial_state(results_root: Path, client: str) -> bool:
    """True if the client has run state but no final report."""
    cdir = _client_dir(results_root, client)
    running = ((cdir / "recon_state.json").exists()
               or _phase0_in_progress(results_root, client))
    return running and not _is_completed(results_root, client)

def _reset_client_state(results_root: Path, client: str) -> None:
    """Clear the resume markers so the next launch starts this client over."""
    cdir = _client_dir(results_root, client)
    for name in (DONE_MARKER, "phase0_state.json", "recon_state.json",
                 "state.json", "final_report.partial.xlsx"):
        try:
            (cdir / name).unlink()
        except OSError:
            pass
    for marker in cdir.glob("*.done"):
        try:
            marker.unlink()
        except OSError:
            pass
    final = cdir / "final_report.xlsx"
    if final.exists():
        try:
            final.replace(cdir / "final_report.prev.xlsx")
        except OSError:
            pass

def cmd_campaign_run(args) -> int:
    from .recipe import ReconConfig
    results_root = Path(ReconConfig.load(args.recon_config).output_dir
                        if Path(args.recon_config).exists() else "results")

    named = list(args.clients or [])
    run_all = getattr(args, "all", False)
    force = getattr(args, "force", False)

    if named:
        clients = named
    elif run_all:
        clients = _discover_clients(results_root)
    else:
        interrupted = [c for c in _discover_clients(results_root)
                       if _has_partial_state(results_root, c)
                       and _ready_scope(results_root, c)]
        candidates = [c for c in _discover_clients(results_root)
                      if _ready_scope(results_root, c)
                      and not _is_completed(results_root, c)
                      and c not in interrupted]

        if interrupted:
            print(f"[campaign] {len(interrupted)} client(s) look interrupted "
                  f"(state on disk, not finished): {', '.join(interrupted)}")
            try:
                ans = input("[campaign] resume them now? [Y/n] ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                ans = "y"
            if ans != "n":
                args.clients = interrupted
                return cmd_campaign_run(args)
            print("[campaign] left interrupted clients as-is (you said no). "
                  f"To resume later: campaign run {' '.join(interrupted)}")

        if not candidates and not interrupted:
            print(f"[campaign] nothing new to run under {results_root}. "
                  f"('campaign status' shows why.)")
            return 0
        if candidates:
            print("[campaign] refusing to run all clients implicitly. Ready to run:")
            for c in candidates:
                n = len(_ready_scope(results_root, c) or [])
                print(f"    {c:<24} {n} target(s)")
            print(f"\nName them:   python -m prima_materia campaign run "
                  f"{' '.join(candidates)}")
            print(f"Or all:      python -m prima_materia campaign run --all")
        return 2

    if not clients:
        print(f"[campaign] no clients under {results_root}. "
              f"Run 'campaign init' first, or pass client names.")
        return 2

    ready: list[tuple[str, list[str]]] = []
    not_ready: list[str] = []
    no_targets: list[str] = []
    completed: list[str] = []
    resuming: list[str] = []
    for c in clients:
        domains = _ready_scope(results_root, c)
        if not domains:
            not_ready.append(c)
            continue
        if not _ready_targets(results_root, c):
            no_targets.append(c)
            continue
        if force:
            if _is_completed(results_root, c) or _has_partial_state(results_root, c):
                _reset_client_state(results_root, c)
            ready.append((c, domains))
            continue
        if _is_completed(results_root, c):
            completed.append(c)
            continue
        if _has_partial_state(results_root, c):
            resuming.append(c)           # interrupted -> resume by default
        ready.append((c, domains))

    if not_ready:
        print(f"[campaign] skipping {len(not_ready)} with no recon domains "
              f"(domains.txt empty/missing): {', '.join(not_ready)}")
    if no_targets:
        print(f"[campaign] skipping {len(no_targets)} with NO scan targets "
              f"({TARGETS_NAME} empty, targets are REQUIRED, recon-only is off): "
              f"{', '.join(no_targets)}")
    if completed:
        print(f"[campaign] skipping {len(completed)} already-completed "
              f"(use --force to re-run): {', '.join(completed)}")
    if resuming:
        print(f"[campaign] resuming {len(resuming)} interrupted client(s) "
              f"(--force to restart from scratch instead): {', '.join(resuming)}")
    if not ready:
        print("[campaign] nothing to launch.")
        return 2

    print(f"[campaign] launching {len(ready)} run(s), "
          f"max {args.max_parallel} at a time:")
    for c, d in ready:
        print(f"    {c}: {len(d)} target(s)")
    if args.dry_run:
        print("[campaign] --dry-run: not spawning. Each would run:")
        for c, _ in ready:
            print(f"    (engagement={c})  python -m prima_materia recon "
                  f"--config {results_root}/{c}/recon_config.json --no-prompt")
        return 0

    running: dict[str, subprocess.Popen] = {}
    logs: dict[str, object] = {}
    queue = list(ready)
    results: dict[str, int] = {}

    def _launch(client: str, domains: list[str]) -> subprocess.Popen | None:
        cdir = _client_dir(results_root, client)
        cdir.mkdir(parents=True, exist_ok=True)
        lock = _client_lock_path(results_root, client)
        if lock.exists():
            try:
                held = int((lock.read_text().strip() or "0"))
            except (OSError, ValueError):
                held = 0
            if held and _pid_alive(held) and not force:
                print(f"[campaign] {client}: already running (lock PID {held}), "
                      f"skipping. Use --force to launch anyway.")
                return None
            if held and not _pid_alive(held):
                log.info("reclaiming stale lock for %s (PID %s gone)", client, held)
        domains_path = cdir / "domains.txt"
        existing = imbibe_domains(domains_path) if domains_path.is_file() else []
        if not existing and domains:
            domains_path.write_text("\n".join(domains) + "\n")
        cfg_path = cdir / "recon_config.json"
        _src = cfg_path if cfg_path.exists() else (
            Path(args.recon_config)
            if args.recon_config and Path(args.recon_config).exists() else None)
        _raw: dict = {}
        if _src is not None:
            rcfg = ReconConfig.load(str(_src))
            try:
                import json as _json
                _raw = _json.loads(Path(_src).read_text())
                if not isinstance(_raw, dict):
                    _raw = {}
            except (OSError, ValueError):
                _raw = {}
        else:
            rcfg = ReconConfig()
        rcfg.engagement_name = client
        rcfg.domains_file = str(domains_path)
        rcfg.output_dir = str(results_root)
        import dataclasses as _dc
        _rc_fields = {f.name for f in _dc.fields(ReconConfig)}
        _extra = {k: v for k, v in _raw.items() if k not in _rc_fields}
        rcfg.dump(cfg_path, redact_env_secrets=True, preserve_extra=_extra)
        logf = open(cdir / "campaign_run.log", "w")
        cmd = [sys.executable, "-m", "prima_materia", "recon",
               "--config", str(cfg_path), "--no-prompt",
               "--with-scan", "--yes"]
        log.info("start %s -> %s", client, cdir)
        child_env = {**os.environ}
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL,
                                stdout=logf, stderr=subprocess.STDOUT,
                                env=child_env, **resources.popen_kwargs())
        logs[client] = logf
        try:
            lock.write_text(str(proc.pid))
        except OSError:
            pass
        return proc

    import sys as _sys
    _want_dash = getattr(args, "dashboard", None)
    if _want_dash is None:
        _want_dash = _sys.stdout.isatty()
    dash = None
    if _want_dash:
        try:
            from .campaign_dashboard import CampaignDashboard
            _configs = {}
            for c, _ in ready:
                cp = _client_dir(results_root, c) / "recon_config.json"
                if cp.exists():
                    try:
                        _configs[c] = ReconConfig.load(str(cp))
                    except Exception:  # noqa: BLE001
                        pass
            dash = CampaignDashboard(results_root, [c for c, _ in ready], _configs)
        except Exception as _e:  # noqa: BLE001
            print(f"[campaign] dashboard unavailable ({_e}); running headless.")
            dash = None

    try:
        while queue or running:
            while queue and len(running) < args.max_parallel:
                client, domains = queue.pop(0)
                proc = _launch(client, domains)
                if proc is None:
                    continue
                running[client] = proc
            time.sleep(1)
            for client in list(running):
                rc = running[client].poll()
                if rc is not None:
                    results[client] = rc
                    del running[client]
                    _lf = logs.pop(client, None)
                    if _lf is not None:
                        try:
                            _lf.close()
                        except OSError:
                            pass
                    try:
                        _client_lock_path(results_root, client).unlink()
                    except OSError:
                        pass
                    if dash is None:
                        tag = "ok" if rc == 0 else f"FAILED (exit {rc})"
                        print(f"[campaign] {client}: {tag}")
            if dash is not None:
                dash.render_once()
    except KeyboardInterrupt:
        print("\n[campaign] interrupted, terminating child runs...")
        for client, proc in running.items():
            resources.kill_tree(proc)
            _lf = logs.pop(client, None)
            if _lf is not None:
                try:
                    _lf.close()
                except OSError:
                    pass
            try:
                _client_lock_path(results_root, client).unlink()
            except OSError:
                pass
        return 130

    ok = sum(1 for rc in results.values() if rc == 0)
    print(f"\n[campaign] done: {ok}/{len(results)} succeeded. "
          f"Reports under {results_root}/<client>/final_report.xlsx")
    return 0 if ok == len(results) else 1
