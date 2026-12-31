#!/usr/bin/env python3
"""Startup interview that collects human-required input for unattended runs."""
from __future__ import annotations

import json
import os
from pathlib import Path

from . import aspect as runmode

def _sanitize_text(s: str) -> str:
    """Light cleanup for free-text fields, stripping control characters."""
    if not s:
        return s
    s = "".join(ch for ch in s if ch == "\t" or ord(ch) >= 32)
    s = s.replace("\t", " ").strip()
    return s

def _ask(prompt: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    try:
        ans = input(f"  {prompt}{suffix}: ").strip()
    except EOFError:
        return default
    return ans or default

def _ask_secret(prompt: str) -> str:
    import sys
    try:
        val = input(f"  {prompt}: ").strip()
    except EOFError:
        return ""
    if val and sys.stdout.isatty():
        try:
            sys.stdout.write("\033[1A\033[2K")
            sys.stdout.write(f"  {prompt}: {'*' * 8}\n")
            sys.stdout.flush()
        except Exception:  # noqa: BLE001
            pass
    return val

def _ask_choice(prompt: str, options: dict, default: str) -> str:
    opt = "  ".join(f"[{k}] {v}" for k, v in options.items())
    try:
        ans = input(f"  {prompt}\n    {opt}\n    choice [{default}]: ").strip().lower()
    except EOFError:
        return default
    return ans if ans in options else default

def _invoking_user_home() -> Path:
    """The home dir of the invoking user, resolving $SUDO_USER under sudo."""
    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user:
        try:
            import pwd
            return Path(pwd.getpwnam(sudo_user).pw_dir)
        except (KeyError, ImportError):
            pass
    return Path.home()

def _subfinder_config_notice() -> None:
    """Print a one-time notice about subfinder's provider-config.yaml."""
    running_as_root = hasattr(os, "geteuid") and os.geteuid() == 0
    root_cfg = Path("/root/.config/subfinder/provider-config.yaml")
    user_cfg = _invoking_user_home() / ".config/subfinder/provider-config.yaml"
    effective_cfg = root_cfg if running_as_root else user_cfg

    if effective_cfg.exists():
        return

    print("\n  " + "-" * 60)
    print("  [subfinder] NOTE, passive subdomain source keys")
    print("  " + "-" * 60)
    print("  subfinder runs fine with NO keys, but source keys (VirusTotal,")
    print("  Censys, SecurityTrails, Chaos, GitHub, Shodan, etc.) greatly")
    print("  improve results. These live in subfinder's OWN config file,")
    print("  which Nigredo does not manage. To set them up:")
    print()
    print("    1) generate the template:  subfinder")
    print(f"    2) edit the file:          {effective_cfg}")
    print("    3) add the API keys you have under each source name")
    print()
    if running_as_root:
        print("  IMPORTANT: because Nigredo runs under sudo/root, subfinder reads")
        print(f"  ROOT's config ({root_cfg}),")
        print("  NOT your user's. Set the keys up there, or run the generate")
        print("  step with the same sudo/root context so the paths match.")
        if user_cfg.exists():
            print(f"  (You DO have a config at {user_cfg} , ")
            print("   but root won't read it. Copy it to root's path if needed.)")
    print("  " + "-" * 60)

def _save_config_key(config_path, key, value) -> None:
    if not config_path:
        return
    try:
        p = Path(config_path)
        cfg = json.loads(p.read_text()) if p.exists() else {}
        cfg[key] = value
        p.write_text(json.dumps(cfg, indent=2))
        print(f"    saved {key} to {p.name}")
    except Exception as e:  # noqa: BLE001
        print(f"    could not save {key}: {e}")

# Paid APIs whose per-client credit budget is set at setup.
_PAID_BUDGETS = [
    ("snov_credit_cap", "Snov.io (email discovery)", "run_snov"),
    ("serpapi_credit_cap", "SerpAPI (LinkThief people + salt dorks)", None),
    ("grayhat_credit_cap", "GrayHatWarfare (bucket search)", "run_buckets"),
    ("shodan_credit_cap", "Shodan (host lookups)", "run_shodan"),
    ("dehashed_credit_cap", "DeHashed (PartyOn breach lookup)", "run_partyon"),
]


def _budget_interview(cfg, config_path, enabled) -> None:
    """Ask the per-client credit budget for each paid API."""
    print("\n  Per-API credit budgets (per client). Enter a number to set the "
          "ceiling,\n  or blank to keep the default. Over the cap the run holds "
          "that\n  step (policy: decline by default) and continues the rest.")
    for field, label, flag in _PAID_BUDGETS:
        if flag is not None and not enabled(flag):
            continue
        default = getattr(cfg, field, None) if cfg is not None else None
        default = 100 if default is None else default
        ans = _ask(f"{label} budget (credits)", str(default))
        try:
            val = int(str(ans).strip())
        except (TypeError, ValueError):
            continue
        if val < 0:
            continue
        if cfg is not None:
            setattr(cfg, field, val)
        runmode.stash(field, val)
        _save_config_key(config_path, field, val)


def run_interview(cfg=None, domains=None, config_path=None) -> None:
    """Collect all upfront answers for an unattended run and stash them."""
    domains = domains or []
    primary = domains[0] if domains else ""
    base = primary.split(".")[0] if primary else ""

    print("\n" + "=" * 62)
    print(" UNATTENDED SETUP, answer everything now, then it runs hands-off")
    print(" (this is the prep checkpoint; run with --manual for step-by-step)")
    print("=" * 62)

    try:
        from .preparation import missing_tools, install_command, imbibe_skips
        miss = [t for t in missing_tools() if t not in imbibe_skips()]
        if miss:
            print("\n  [!] Some external tools are NOT installed. The run will")
            print("      SKIP the features that need them. To install: run")
            print("      './nigredo.sh tools'  (apt/npm steps prompt for sudo). Missing:")
            for t in miss:
                print(f"        - {t:14} {install_command(t)}")
            from .aspect import conjure_choice
            proceed = conjure_choice(
                "\n  Proceed anyway with these SKIPPED? [y/N]: ",
                {"y": True, "yes": True, "n": False, "no": False},
                default=False)
            if not proceed:
                print("  Aborting so you can install the missing tools first.")
                raise SystemExit(0)
            print("  Proceeding with a partial toolset (you acknowledged the skips).")
    except SystemExit:
        raise
    except Exception as e:  # noqa: BLE001
        print(f"  [tools] check skipped: {e}")

    from pathlib import Path as _P
    _nessus_search_dirs = [_P(".")]
    if config_path:
        _nessus_search_dirs.insert(0, _P(config_path).resolve().parent)
    nessus_files = []
    for _d in _nessus_search_dirs:
        nessus_files = [str(p) for p in _d.rglob("*.nessus")]
        if nessus_files:
            break
    if nessus_files:
        print(f"\n  [nessus] found {len(nessus_files)} .nessus file(s) already "
              f"in place, using them (no need to re-enter a folder).")
    else:
        print("\n  nmap always runs. You can ALSO seed from Nessus .nessus file(s)")
        print("  so the two sources cross-validate the target map. Point to a")
        print("  DIRECTORY and every .nessus file in it (top level) will be merged.")
        try:
            ndir = input("  Directory containing .nessus files "
                         "(blank to skip): ").strip()
        except EOFError:
            ndir = ""
        if ndir:
            ndp = _P(ndir).expanduser()
            if ndp.is_dir():
                found = sorted(p for p in ndp.iterdir()
                               if p.is_file() and p.suffix.lower() == ".nessus")
                nessus_files = [str(p) for p in found]
                if nessus_files:
                    print(f"  [nessus] merged {len(nessus_files)} Nessus file(s):")
                    for p in found:
                        print(f"           - {p.name}")
                else:
                    print(f"  [nessus] no .nessus files found in {ndp}")
            else:
                print(f"  [nessus] not a directory: {ndp}, skipping")
    if nessus_files:
        runmode.stash("nessus_files", nessus_files)
        try:
            from pathlib import Path as _P
            tpath = _P("targets.txt")
            has_targets = tpath.exists() and bool(
                [ln for ln in tpath.read_text().splitlines()
                 if ln.strip() and not ln.strip().startswith("#")])
            if not has_targets:
                from . import nessus_import
                nessus_import.seed_scope_from_nessus(nessus_files, "targets.txt")
        except Exception as _e:  # noqa: BLE001
            print(f"  [scope] Nessus seeding skipped: {_e}")

    def enabled(flag: str) -> bool:
        return bool(getattr(cfg, flag, True)) if cfg else True

    mode_opts = {"w": "words + extensions", "f": "files only",
                 "b": "both", "c": "custom path"}
    if enabled("feroxbuster_enabled"):
        m = _ask_choice("feroxbuster wordlist mode? (files+dirs recursion)",
                        mode_opts, "b")
        runmode.stash("ferox_mode", m)
        _save_config_key(config_path, "ferox_mode", m)
        if m == "c":
            _cwl = _ask("feroxbuster custom wordlist path")
            runmode.stash("ferox_custom_wordlist", _cwl)
            _save_config_key(config_path, "ferox_custom_wordlist", _cwl)
        else:
            size = _ask_choice(
                "feroxbuster wordlist size?",
                {"s": "small  (raft-small, fastest)",
                 "m": "medium (raft-medium, balanced)",
                 "l": "large  (raft-large, thorough but slow)"}, "m")
            runmode.stash("ferox_wordlist_size", size)
            _save_config_key(config_path, "ferox_wordlist_size", size)

    if enabled("ffuf_enabled"):
        fsz = _ask_choice(
            "ffuf directory wordlist size?",
            {"s": "small  (raft-small-directories, fastest)",
             "m": "medium (raft-medium-directories, balanced)",
             "l": "large  (raft-large-directories, thorough but slow)"}, "m")
        runmode.stash("ffuf_wordlist_size", fsz)
        _save_config_key(config_path, "ffuf_wordlist_size", fsz)

    if enabled("run_cloud_enum") if hasattr(cfg, "run_cloud_enum") else True:
        cdepth = _ask_choice(
            "cloud_enum depth? (active bucket brute-force)",
            {"normal": "normal (curated ~149 names, recommended)",
             "full": "full   (stock ~306 fuzz.txt, thorough but slower)"},
            "normal")
        runmode.stash("cloud_enum_depth", cdepth)
        _save_config_key(config_path, "cloud_enum_depth", cdepth)

    if enabled("run_funnelweb") if hasattr(cfg, "run_funnelweb") else True:
        script = "FunnelWeb.py"
        runmode.stash("funnelweb_script", script)
        _save_config_key(config_path, "funnelweb_script", script)

    if enabled("run_buckets") or enabled("run_cloud_enum"):
        company = _sanitize_text(_ask(f"Company/org name (for bucket & cloud search)", base))
        runmode.stash("company", company)
        if company:
            _save_config_key(config_path, "company", company)
        if not company or company == base:
            runmode.stash("company_unverified", True)
            runmode.add_note(
                f"Company name for bucket/cloud search was not explicitly set; "
                f"used domain-derived '{company or base}'. Bucket/cloud_enum "
                f"results may be incomplete or inaccurate, verify the real "
                f"company name and re-run those tools if needed.")
            print("    (note: using domain-derived name; report will flag it "
                  "as possibly inaccurate)")

    if enabled("run_buckets"):
        tier = _ask_choice(
            "GrayHatWarfare API tier? (higher unlocks regex + more results)",
            {"l": "low (free, keyword only, capped)",
             "m": "medium (base, more keywords/results)",
             "h": "high (premium, regex sensitive-file search, full results, sort)",
             "x": "max (enterprise, unlimited paging)"}, "l")
        tier_map = {"l": "low", "m": "medium", "h": "high", "x": "max"}
        runmode.stash("grayhat_tier", tier_map.get(tier, "low"))
        _save_config_key(config_path, "grayhat_tier", tier_map.get(tier, "low"))

    if enabled("run_trufflehog") or enabled("run_gitleaks"):
        org = _sanitize_text(_ask("GitHub org / handle (blank = derive from domain)", base))
        runmode.stash("github_org", org)
        if org:
            _save_config_key(config_path, "github_org", org)
        if not org or org == base:
            runmode.stash("github_org_unverified", True)

    if enabled("run_mercurius"):
        biz = _sanitize_text(_ask("Business name as it appears on LinkedIn", base))
        runmode.stash("email_business", biz)
        if biz:
            _save_config_key(config_path, "email_business", biz)
        fmt = _ask("Email format (tokens {first} {last} {f} {l})", "{first}.{last}")
        runmode.stash("email_format", fmt)
        if fmt:
            _save_config_key(config_path, "email_format", fmt)

    print("\n  Forwarding proxy (optional), routes the target-hitting HTTP")
    print("  tools (web probe, ffuf, feroxbuster) through one proxy so the")
    print("  target sees the proxy's address. Blank = connect direct.")
    fp = _ask("Forwarding proxy URL (e.g. http://host:port, blank = none)")
    runmode.stash("forward_proxy", fp)
    _save_config_key(config_path, "forward_proxy", fp)

    print("\n  Same-host redirects: when an in-scope target redirects to the")
    print("  SAME host on a different path (e.g. https://site.com -> ")
    print("  https://site.com/login/), following it keeps the useful landing")
    print("  page instead of dropping it. Cross-host redirects (to Okta, MSO,")
    print("  etc.) are NEVER followed either way, that off-scope protection")
    print("  stays. Recommended: Y.")
    follow = _ask("Follow same-host redirects? [Y/n]", "Y").strip().lower()
    runmode.stash("follow_same_host_redirects", follow not in ("n", "no"))
    _save_config_key(config_path, "follow_same_host_redirects", follow not in ("n", "no"))

    def _key_prompt(field, env_name, prompt, needed_when):
        if not needed_when:
            return
        stashed = runmode.answer(field, "")
        if bool(getattr(cfg, field, "") if cfg else ""):
            return
        if stashed:
            _save_config_key(config_path, field, stashed)
            return
        if bool(os.getenv(env_name, "")):
            return
        val = _ask_secret(prompt)
        if val:
            runmode.stash(field, val)
            _save_config_key(config_path, field, val)

    print("\n  API keys, to SKIP a tool for this client, leave its key blank:")
    if enabled("run_salt") or enabled("run_mercurius"):
        from .aspect import conjure_choice
        print("    search provider (file + email enum). Pick ONE; you enter its")
        print("    key next. SerpAPI/Serper run Google dorks (site:/filetype:) and")
        print("    Firecrawl honors them too; Tavily/Exa/TinyFish/Brave are REST")
        print("    (keyword/neural); Parallel is a research API; DuckDuckGo needs")
        print("    no key. Type the name; default is SerpAPI.")
        _prov = conjure_choice(
            "    provider [serpapi/serper/tavily/brave/exa/parallel/firecrawl/"
            "tinyfish/duckduckgo] (default serpapi): ",
            {"s": "serpapi", "serpapi": "serpapi", "serper": "serper",
             "t": "tavily", "tavily": "tavily", "b": "brave", "brave": "brave",
             "e": "exa", "exa": "exa", "p": "parallel", "parallel": "parallel",
             "f": "firecrawl", "firecrawl": "firecrawl", "tinyfish": "tinyfish",
             "d": "duckduckgo", "duckduckgo": "duckduckgo", "ddg": "duckduckgo"},
            default="serpapi")
        runmode.stash("search_provider", _prov)
        _save_config_key(config_path, "search_provider", _prov)
        _prov_key = {
            "serpapi": ("serpapi_key", "SERPAPI_KEY", "SerpAPI key"),
            "serper": ("serper_key", "SERPER_API_KEY", "Serper API key"),
            "tavily": ("tavily_key", "TAVILY_API_KEY", "Tavily API key"),
            "brave": ("brave_key", "BRAVE_API_KEY", "Brave Search API key"),
            "exa": ("exa_key", "EXA_API_KEY", "Exa API key"),
            "parallel": ("parallel_key", "PARALLEL_API_KEY", "Parallel API key"),
            "firecrawl": ("firecrawl_key", "FIRECRAWL_API_KEY", "Firecrawl API key"),
            "tinyfish": ("tinyfish_key", "TINYFISH_API_KEY", "TinyFish API key"),
        }.get(_prov)
        if _prov_key:
            _key_prompt(_prov_key[0], _prov_key[1],
                        _prov_key[2] + " (file + email enum), blank to skip", True)
        else:
            print("    DuckDuckGo selected, no key needed.")
    if enabled("run_salt"):
        from .aspect import conjure_choice
        print("    salt file search: BASIC = metadata files only")
        print("    (pdf/doc(x)/xls(x)/ppt(x)/csv, ~8 credits). FULL = every file")
        print("    type + secret dorks (~60 credits).")
        _fe = conjure_choice(
            "    salt, [B]asic (default) / [F]ull? [B/f]: ",
            {"b": "basic", "basic": "basic", "f": "full", "full": "full"},
            default="basic")
        runmode.stash("salt_mode", _fe)
        _save_config_key(config_path, "salt_mode", _fe)
    _key_prompt("snov_client_id", "SNOV_CLIENT_ID",
                "Snov.io client ID (email discovery), blank to skip", enabled("run_snov"))
    _key_prompt("snov_client_secret", "SNOV_CLIENT_SECRET",
                "Snov.io client secret (email discovery), blank to skip", enabled("run_snov"))
    _key_prompt("grayhat_api_key", "GRAYHAT_API_KEY",
                "GrayHatWarfare key (bucket search), blank to skip", enabled("run_buckets"))
    _key_prompt("shodan_api_key", "SHODAN_API_KEY",
                "Shodan key (host lookup + optional on-demand scan; free "
                "InternetDB works without it), blank to skip the key-gated parts",
                enabled("run_shodan"))
    if enabled("run_shodan"):
        _have_shodan = bool(getattr(cfg, "shodan_api_key", "") if cfg else "") \
            or bool(os.getenv("SHODAN_API_KEY", "")) \
            or bool(runmode.answer("shodan_api_key", ""))
        if _have_shodan:
            print("\n  WARNING: Shodan on-demand scan will have SHODAN (a 3rd "
                  "party) ACTIVELY SCAN the target hosts from their infrastructure.")
            ans = _ask("Run Shodan on-demand scan on discovered IPs? [y/N]", "N").strip().lower()
            want = ans in ("y", "yes")
            runmode.stash("shodan_ondemand_scan", want)
            _save_config_key(config_path, "shodan_ondemand_scan", want)
    _key_prompt("github_token", "GITHUB_TOKEN",
                "GitHub token (repo enumeration + secret scanning), blank to skip",
                enabled("run_trufflehog") or enabled("run_gitleaks"))

    if enabled("run_subdomains"):
        _subfinder_config_notice()

    if enabled("run_partyon"):
        print("\n  PartyOn (breach/credential lookup):")
        _dh_stashed = runmode.answer("dehashed_api_key", "")
        if bool(getattr(cfg, "dehashed_api_key", "") if cfg else ""):
            pass
        elif _dh_stashed:
            _save_config_key(config_path, "dehashed_api_key", _dh_stashed)
        elif not bool(os.getenv("DEHASHED_API_KEY", "")):
            key = _ask_secret("DeHashed API key (blank = skip PartyOn)")
            if key:
                runmode.stash("dehashed_api_key", key)
                _save_config_key(config_path, "dehashed_api_key", key)
        from .aspect import conjure_choice
        print("    PartyOn can pull DeHashed results only, or also run the credential-")
        print("    spray engine (this FIRES credential stuffing at the client).")
        spray = conjure_choice(
            "    Mode, [R]esults only (default) / [F]ull harvest+spray? [R/f]: ",
            {"r": False, "results": False, "n": False,
             "f": True, "full": True, "spray": True, "y": True},
            default=False)
        runmode.stash("partyon_spray", spray)
        _save_config_key(config_path, "partyon_spray", spray)
        _pt = _ask("    PartyOn provider [auto/microsoft/entra/google/okta] (auto detects)", "auto")
        runmode.stash("partyon_target", _pt)
        _save_config_key(config_path, "partyon_target", _pt)
        if spray:
            proxy = _ask("PartyOn proxy URL for spray (blank = no --url)")
            runmode.stash("partyon_proxy", proxy)
            _save_config_key(config_path, "partyon_proxy", proxy)
            if proxy:
                secs = _ask("PartyOn delay seconds (min 3)", "3")
                runmode.stash("partyon_seconds", secs)
                try:
                    _save_config_key(config_path, "partyon_seconds", int(secs))
                except (TypeError, ValueError):
                    _save_config_key(config_path, "partyon_seconds", 3)
        runmode.stash("partyon_domain", primary)

    print("\n  RAM (ReSpray Automation Module) runs as the LAST step and FIRES a")
    print("  credential spray at the client (Microsoft/Entra or Okta).")
    from .aspect import conjure_choice as _ram_choice
    _ram = _ram_choice("    Run RAM credential spray at the end? [y/N]: ",
                       {"y": True, "yes": True, "n": False, "no": False},
                       default=False)
    runmode.stash("run_ram", _ram)
    _save_config_key(config_path, "run_ram", _ram)
    if _ram:
        _rp = _ask("    RAM proxy pool (comma-separated; blank = none, NOT recommended)")
        runmode.stash("ram_proxy", _rp)
        _save_config_key(config_path, "ram_proxy", _rp)
        _rpr = _ask("    RAM provider [auto/microsoft/entra/okta] (auto detects)", "auto")
        runmode.stash("ram_provider", _rpr)
        _save_config_key(config_path, "ram_provider", _rpr)

    _budget_interview(cfg, config_path, enabled)
    print("\n[interview] all answers recorded, starting unattended run.\n")
