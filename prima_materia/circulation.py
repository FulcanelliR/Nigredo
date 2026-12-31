"""Phase 1 (passive recon) + Phase 2 (email/breach) orchestrator."""
from __future__ import annotations

import json
import time
from pathlib import Path

from .recipe import ReconConfig, imbibe_domains
from . import vigil as preflight

class ReconOrchestrator:
    def __init__(self, cfg: ReconConfig, dry_run: bool = False,
                 prompt_between: bool = True, config_path: str = None,
                 assume_yes: bool = False):
        self.cfg = cfg
        self.dry_run = dry_run
        self.prompt_between = prompt_between
        self.assume_yes = assume_yes
        self.outdir = Path(cfg.output_dir) / cfg.engagement_name
        self.outdir.mkdir(parents=True, exist_ok=True)
        self.command_log = self.outdir / "commands.log"
        self.state_file = self.outdir / "recon_state.json"
        from .tally import CreditLedger
        self.ledger = CreditLedger(self.outdir, caps={
            "snov": getattr(cfg, "snov_credit_cap", None),
            "grayhat": getattr(cfg, "grayhat_credit_cap", None),
            "shodan": getattr(cfg, "shodan_credit_cap", None),
            "serpapi": getattr(cfg, "serpapi_credit_cap", None),
            "dehashed": getattr(cfg, "dehashed_credit_cap", None),
        }, policy=getattr(cfg, "over_cap_policy", "decline"),
           prompt_timeout=getattr(cfg, "over_cap_prompt_timeout", 120))
        self._resolvers_prompted = ""
        self._company_prompted = None
        self._org_prompted = None
        self._config_path = config_path
        self._primary_domain = ""
        self.funnelweb_summaries = []
        from .hearthbeat import Hearthbeat
        self.hearthbeat = Hearthbeat(self.outdir)
        self.hearthbeat.start_spacebar_watch()

    def _forward_proxy(self) -> str:
        """Forwarding proxy for target-hitting HTTP tools."""
        try:
            from .aspect import answer, has_answer
            if has_answer("forward_proxy"):
                return answer("forward_proxy", "") or ""
        except Exception:  # noqa: BLE001
            pass
        return getattr(self.cfg, "forward_proxy", "") or ""

    def _resolve_fqdn_pairs(self, domain: str):
        """Build the confirmed FQDN<->IP pairs and persist the derivation."""
        from . import fqdn_resolve as fr

        dnsx_pairs = fr.gather_dnsx_pairs(self.outdir)
        if not dnsx_pairs:
            return

        nessus_pairs = {}
        nessus_hosts = getattr(self, "_nessus_hosts", None)
        if nessus_hosts:
            nessus_pairs = fr.gather_nessus_pairs(nessus_hosts)

        from .athanor import _dig_ipv4, _dig_reverse
        fwd = lambda f: _dig_ipv4(f, self.command_log)
        rev = lambda ip: _dig_reverse(ip, self.command_log)

        result = fr.resolve_pairs(dnsx_pairs, nessus_pairs, fwd, rev)
        out = fr.fix_pairs_json(result, self.outdir)

        n1 = len(result.confirmed_1to1)
        nm = len(result.confirmed_multi)
        nu = len(result.unconfirmed)
        print(f"[fqdn] {domain}: {n1} confirmed 1:1 (full scan), {nm} multi "
              f"(harvest-only), {nu} unconfirmed (report-only) -> {out.name}")

    def _get_org(self, domain: str) -> str:
        """GitHub org/handle for the secret scanners, or "" to skip."""
        if self._org_prompted is not None:
            return self._org_prompted
        from .aspect import is_unattended, has_answer, answer
        if self.dry_run:
            self._org_prompted = ""
            return ""
        cfg_org = (getattr(self.cfg, "github_org", "") or "").strip()
        if cfg_org:
            self._org_prompted = cfg_org
            return self._org_prompted
        if is_unattended():
            self._org_prompted = (
                (answer("github_org", "") or "").strip()
                if has_answer("github_org") else "")
            return self._org_prompted
        base = domain.split(".")[0]
        try:
            ans = input(f"  GitHub org/handle for {domain} to scan for leaked "
                        f"secrets (blank to SKIP - we do NOT guess '{base}'): "
                        ).strip()
        except EOFError:
            ans = ""
        self._org_prompted = ans
        return self._org_prompted

    def _get_company(self, domain: str) -> str:
        """Company name, reused across bucket tools."""
        if self._company_prompted is not None:
            return self._company_prompted
        from .aspect import is_unattended, answer
        if self.dry_run:
            self._company_prompted = ""
            return ""
        if is_unattended():
            from .aspect import has_answer
            _base = domain.split(".")[0]
            if has_answer("company"):
                self._company_prompted = answer("company", _base) or _base
            else:
                self._company_prompted = getattr(self.cfg, "company", "") or _base
            return self._company_prompted
        try:
            ans = input(f"  Company name for {domain} bucket search "
                        "(blank to search domain only): ").strip()
        except EOFError:
            ans = ""
        self._company_prompted = ans
        return ans

    def _gate(self, label: str) -> bool:
        """Ask whether to run the next tool/phase; True to proceed, False to skip."""
        from .aspect import is_unattended, conjure_choice
        if not self.prompt_between or self.dry_run or is_unattended():
            return True
        return conjure_choice(
            f"  -> run {label}? [Y/n/q] ",
            {"y": True, "yes": True, "n": False, "no": False, "skip": False},
            default=True)

    def _load_state(self) -> dict:
        default = {"done": {}, "completed": False}
        if self.state_file.exists():
            try:
                state = json.loads(self.state_file.read_text())
            except (ValueError, OSError):
                return dict(default)
            if not isinstance(state, dict):
                return dict(default)
            state.setdefault("done", {})
            state.setdefault("completed", False)
            return state
        return dict(default)

    def _save_state(self, state: dict) -> None:
        if self.dry_run:
            return
        import os as _os
        tmp = self.state_file.with_suffix(self.state_file.suffix + ".tmp")
        tmp.write_text(json.dumps(state, indent=2))
        _os.replace(tmp, self.state_file)

    def _fresh_start_if_completed(self) -> None:
        """Archive a completed prior recon run and start clean."""
        if self.dry_run:
            return
        if (self.outdir / ".campaign").exists():
            return
        if not self.state_file.exists():
            return
        try:
            prev = json.loads(self.state_file.read_text())
        except (json.JSONDecodeError, OSError):
            return
        if prev.get("completed"):
            import datetime
            stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            archived = self.outdir.parent / f"{self.outdir.name}_archived_{stamp}"
            self.outdir.rename(archived)
            self.outdir.mkdir(parents=True, exist_ok=True)
            self.command_log = self.outdir / "commands.log"
            self.state_file = self.outdir / "recon_state.json"
            print(f"[i] previous recon was complete, archived to {archived.name}, "
                  f"starting fresh")

    def _is_done(self, state: dict, domain: str, tool: str) -> bool:
        return tool in state["done"].get(domain, [])

    def _mark_done(self, state: dict, domain: str, tool: str) -> None:
        state["done"].setdefault(domain, []).append(tool)
        self._save_state(state)

    def run(self):
        from .quench import install_graceful_stop_handler, GracefulStop
        install_graceful_stop_handler()
        domains = imbibe_domains(self.cfg.domains_file)
        print(f"[i] {len(domains)} domain(s) loaded from {self.cfg.domains_file}")
        if domains and not self._primary_domain:
            self._primary_domain = domains[0]

        self._fresh_start_if_completed()

        all_tools = preflight.PHASE1_TOOLS + preflight.PHASE2_TOOLS
        enabled_tools = [t for t in all_tools
                         if getattr(self.cfg, f"run_{t}", True)]
        if not enabled_tools:
            enabled_tools = all_tools
        statuses = preflight.run_preflight(
            enabled_tools,
            config_keys=self.cfg.config_keys())
        print(preflight.format_preflight(statuses))
        ready = {name for name, st in statuses.items() if st.ready}

        state = self._load_state()

        from . import vitals as _res
        for domain in domains:
            print(f"\n=== {domain} ===")
            _res.log_snapshot(self.outdir, f"before-phase1:{domain}")
            try:
                if self._gate(f"PHASE 1 (passive recon) for {domain}"):
                    self._run_phase1(domain, ready, state)
                if self._gate(f"PHASE 2 (email) for {domain}"):
                    self._run_phase2(domain, ready, state)
            except KeyboardInterrupt:
                self._save_state(state)
                print("\n[i] operator quit; progress saved, resume to continue.")
                return
            except GracefulStop:
                self._save_state(state)
                print("\n[i] stop requested (SIGTERM); progress saved, building a "
                      "partial report of what completed so far…")
                self._build_final_report(
                    report_path=self.outdir / "final_report.partial.xlsx",
                    mark_complete=False)
                return
            except Exception as e:  # noqa: BLE001
                import traceback
                print(f"\n[!] {domain}: unhandled error in a recon phase, "
                      f"continuing with the rest of the run.\n    {type(e).__name__}: {e}")
                traceback.print_exc()
                self._save_state(state)

        state["completed"] = True
        self._save_state(state)
        print(f"\n[\u2713] recon complete. Output in {self.outdir}")

        try:
            self.ledger.print_total()
        except Exception:  # noqa: BLE001
            pass

        _res.log_snapshot(self.outdir, "before-final-stage")
        self._run_final_stage()
        _res.log_snapshot(self.outdir, "after-final-stage")

        self._run_ram_spray()

        self._build_final_report()

    def _run_ram_spray(self):
        """Optional RAM credential spray, the LAST step, operator-gated. Only
        runs if the operator opted in (run_ram) AND confirms the gate, so it
        never fires unattended without an explicit opt-in."""
        if self.dry_run:
            return
        if not getattr(self.cfg, "run_ram", False):
            return
        if not self._gate("RAM credential spray (active, final step)"):
            return
        try:
            from . import ram
            doms = imbibe_domains(self.cfg.domains_file) or []
            domain = (doms[0] if doms else self._primary_domain) or ""
            if not domain:
                print("[ram] no target domain; skipping spray")
                return
            ram.transmute(domain, self.outdir, self.command_log,
                          provider=getattr(self.cfg, "ram_provider", "auto"),
                          proxy=getattr(self.cfg, "ram_proxy", "") or "",
                          lockout=getattr(self.cfg, "ram_lockout", None),
                          wait_min=getattr(self.cfg, "ram_wait_min", None),
                          rate=getattr(self.cfg, "ram_rate", None),
                          pause=getattr(self.cfg, "ram_pause", None),
                          binary=getattr(self.cfg, "ram_binary", "ram"))
        except Exception as e:  # noqa: BLE001
            print(f"[ram] spray step failed: {e}")

    def _build_final_report(self, report_path=None, mark_complete: bool = True):
        """Build the engagement workbook."""
        if self.dry_run:
            return
        try:
            from . import rubedo as report
            path = report.coagula_report(
                self.outdir,
                report_path=report_path,
                funnelweb_summaries=self.funnelweb_summaries,
                spray_domains=imbibe_domains(self.cfg.domains_file),
                ledger=self.ledger)
            print(f"[\u2713] final report: {path}")
            if mark_complete:
                try:
                    (self.outdir / ".campaign_complete").write_text(
                        f"completed {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
                except OSError:
                    pass
        except Exception as e:
            print(f"[!] report build failed: {e}")

    def _cve_ids_from_csv(self) -> list:
        """Read deduped CVE IDs from cvemap_findings.csv."""
        import csv as _csv
        p = self.outdir / "cvemap_findings.csv"
        ids = set()
        if p.is_file():
            try:
                with open(p, newline="") as f:
                    for row in _csv.reader(f):
                        for cell in row:
                            c = (cell or "").strip().upper()
                            if c.startswith("CVE-"):
                                ids.add(c)
            except OSError:
                pass
        return sorted(ids)

    def _dispatch(self, label, state, domain, tool_key, fn, *args,
                  targets=None, action=None, **kwargs):
        """Single tool-execution path handling resume, audit, interrupt, and markers."""
        from .quench import _prompt_menu
        from . import scribe as audit

        if tool_key and audit.is_complete(self.outdir, tool_key, domain):
            print(f"[resume] {label}: already complete, skipping")
            if not self._is_done(state, domain, tool_key):
                self._mark_done(state, domain, tool_key)
            self.hearthbeat.beat(f"{label} (skipped/resume)")
            return

        audit.log_action(self.command_log, tool_key or label, action or label)
        if targets is not None:
            audit.seal_targets(self.outdir, tool_key or label, targets)

        self.hearthbeat.tool_starting()
        self.hearthbeat.set_current_tool(label)
        while True:
            try:
                fn(*args, **kwargs)
                if tool_key:
                    if not self.dry_run:
                        audit.mark_complete(self.outdir, tool_key, domain)
                    self._mark_done(state, domain, tool_key)
                self.hearthbeat.beat(label)
                return
            except KeyboardInterrupt:
                act = _prompt_menu(label, resumable=False)
                if act == "s":
                    print(f"[i] skipped '{label}', continuing to the next tool.")
                    if tool_key:
                        self._mark_done(state, domain, tool_key)
                    return
                if act == "q":
                    raise
                print(f"[i] retrying '{label}'…")
                continue
            except Exception as e:  # noqa: BLE001
                etype = type(e).__name__
                msg = str(e)
                if "429" in msg or "Too Many Requests" in msg or "quota" in msg.lower():
                    print(f"[{label}] API rate limit / quota hit ({etype}), "
                          f"saving any partial results and continuing to the next tool.")
                else:
                    print(f"[{label}] error ({etype}): {msg[:200]}, continuing "
                          f"to the next tool.")
                if tool_key:
                    audit.log_action(self.command_log, tool_key or label,
                                     f"FAILED: {etype}: {msg[:200]}")
                    audit.append_error(self.outdir, tool_key or label,
                                       f"{etype}: {msg}", completed=False)
                self.hearthbeat.beat(f"{label} (errored)")
                return

    def _run_phase1(self, domain: str, ready: set, state: dict):
        cfg = self.cfg

        if cfg.run_dnsrecon and "dnsrecon" in ready and not self._is_done(state, domain, "dnsrecon"):
            if self._gate("dnsrecon"):
                from . import dnsrecon_tool
                print("[phase1] dnsrecon")
                self._dispatch("dnsrecon", state, domain, "dnsrecon",
                               dnsrecon_tool.process_domain,
                               domain, self.outdir, self.command_log,
                               dry_run=self.dry_run,
                               lifetime=getattr(cfg, "dnsrecon_lifetime", 10.0),
                               targets=[domain], action=f"dnsrecon -d {domain}")

        if cfg.run_dnstwist and "dnstwist" in ready and not self._is_done(state, domain, "dnstwist"):
            if self._gate("dnstwist"):
                from . import dnstwist_tool
                print("[phase1] dnstwist")
                self._dispatch("dnstwist", state, domain, "dnstwist",
                               dnstwist_tool.process_domain,
                               domain, self.outdir, self.command_log,
                               whois=getattr(cfg, "dnstwist_whois", False),
                               backfill=getattr(cfg, "dnstwist_backfill", True),
                               whois_delay=getattr(cfg, "dnstwist_whois_delay", 2.0),
                               dry_run=self.dry_run,
                               targets=[domain], action=f"dnstwist {domain}")

        if cfg.run_dkim and "dkim" in ready and not self._is_done(state, domain, "dkim"):
            if self._gate("dkim"):
                from . import dkim
                _wl = cfg.dkim_wordlist or ""
                if not _wl:
                    print("[phase1] dkim: no wordlist configured, using bundled "
                          "full selector list")
                else:
                    print("[phase1] dkim")
                def _run_dkim():
                    if not self.dry_run:
                        selectors = dkim.imbibe_selectors(_wl)
                        if not selectors:
                            print("[dkim] no selectors available (bundled list "
                                  "missing?), skipping")
                            return
                        hits = dkim.brute_dkim(domain, selectors)
                        self.__dict__.setdefault("_dkim_hits", {})[domain] = [h.record for h in hits]
                        safe = domain.replace("/", "_")
                        (self.outdir / f"dkim_{safe}.txt").write_text(dkim.purify_report(domain, hits))
                self._dispatch("dkim", state, domain, "dkim", _run_dkim,
                               targets=[domain],
                               action=f"dkim selector brute -d {domain} "
                                      f"(wordlist={_wl or 'bundled'})")

        if getattr(cfg, "run_record_audit", True) and "record_audit" in ready \
                and not self._is_done(state, domain, "record_audit"):
            if self._gate("record_audit"):
                from . import record_audit
                print("[phase1] record_audit")
                def _run_record_audit():
                    if not self.dry_run:
                        dkim_recs = self.__dict__.get("_dkim_hits", {}).get(domain)
                        findings = record_audit.audit_domain(
                            domain, dkim_records=dkim_recs,
                            dkim_wordlist=cfg.dkim_wordlist or "")
                        record_audit.fix_report_files(self.outdir, domain, findings)
                        if getattr(cfg, "run_email_identity", True):
                            try:
                                from . import email_identity
                                email_identity.run_email_identity(
                                    domain, self.outdir, dkim_records=dkim_recs)
                            except Exception as _e:  # noqa: BLE001
                                print(f"[record_audit] email/identity fingerprint "
                                      f"skipped: {_e}")
                self._dispatch("record_audit", state, domain, "record_audit",
                               _run_record_audit, targets=[domain],
                               action=f"record audit (SPF/DMARC/DKIM/DNSSEC/CAA/"
                                      f"MTA-STS) -d {domain}")

        if getattr(cfg, "run_asnmap", True) and "asnmap" in ready \
                and not self._is_done(state, domain, "asnmap"):
            if self._gate("asnmap (ASN -> netblock DISCOVERY, recorded not scanned)"):
                from . import asnmap_tool
                print("[phase1] asnmap")
                self._dispatch("asnmap", state, domain, "asnmap",
                               asnmap_tool.process_domain,
                               domain, self.outdir, self.command_log,
                               dry_run=self.dry_run,
                               iptoasn_dataset=getattr(cfg, "iptoasn_dataset", ""),
                               drop_cdn=getattr(cfg, "asnmap_drop_cdn", True),
                               targets=[domain],
                               action=f"asnmap -d {domain} (discovery only, not scanned)")

        if getattr(cfg, "run_origin", True) and "origin" in ready \
                and not self._is_done(state, domain, "origin"):
            if self._gate("origin (WAF/CDN origin DISCOVERY, recorded not scanned)"):
                from . import origin_tool
                print("[phase1] origin")
                self._dispatch("origin", state, domain, "origin",
                               origin_tool.process_domain,
                               domain, self.outdir, self.command_log,
                               dry_run=self.dry_run,
                               validate=getattr(cfg, "origin_validate", False),
                               max_candidates=getattr(cfg, "origin_max_candidates", 40),
                               securitytrails_key=getattr(cfg, "securitytrails_api_key", ""),
                               virustotal_key=getattr(cfg, "virustotal_api_key", ""),
                               targets=[domain],
                               action=f"origin discovery -d {domain} (not scanned)")

        if cfg.run_subdomains and "subdomains" in ready and not self._is_done(state, domain, "subdomains"):
            from . import scribe as _audit
            if _audit.is_complete(self.outdir, "subdomains", domain):
                print("[phase1] subdomains: already done in phase 0 discovery, skipping re-enumeration")
                self._mark_done(state, domain, "subdomains")
            elif self._gate("subdomains (subfinder|shuffledns|dnsx)"):
                from . import subdomains
                print("[phase1] subdomains")
                resolvers = cfg.resolvers_file or self._prompt_resolvers_once()
                def _run_subdomains():
                    subdomains.process_domain(domain, self.outdir, self.command_log,
                                              resolvers=resolvers, dry_run=self.dry_run)
                self._dispatch("subdomains", state, domain, "subdomains",
                               _run_subdomains, targets=[domain],
                               action=f"subfinder|shuffledns|dnsx -d {domain}")

        from . import scribe as _audit
        if (cfg.run_subdomains and "subdomains" in ready
                and _audit.is_complete(self.outdir, "subdomains", domain)):
            resolvers = cfg.resolvers_file or self._prompt_resolvers_once()

            if getattr(cfg, "run_takeover", True) and not self._is_done(state, domain, "takeover"):
                from . import takeover
                print("[phase1] subdomain takeover (single master-list pass)")
                def _run_takeover():
                    takeover.run_takeover(
                        self.outdir, self.command_log,
                        rate_limit=getattr(cfg, "nuclei_rate_limit", 150),
                        proxy=self._forward_proxy(), dry_run=self.dry_run)
                self._dispatch("takeover", state, domain, "takeover",
                               _run_takeover, targets=[domain],
                               action="nuclei -tags takeover (master list)")

            if getattr(cfg, "run_submutate", True) and not self._is_done(state, domain, "submutate"):
                from . import submutate
                print("[phase1] subdomain mutations")
                def _run_submutate():
                    submutate.process_domain(
                        domain, self.outdir, self.command_log,
                        resolvers=resolvers,
                        max_words=getattr(cfg, "submutate_max_words", 40),
                        max_candidates=getattr(cfg, "submutate_max_candidates", 5000),
                        proxy=self._forward_proxy(), dry_run=self.dry_run)
                self._dispatch("submutate", state, domain, "submutate",
                               _run_submutate, targets=[domain],
                               action=f"subdomain mutations -d {domain}")

            if getattr(cfg, "run_fqdn_resolve", True) and not self._is_done(state, domain, "fqdn_resolve"):
                try:
                    self._resolve_fqdn_pairs(domain)
                    self._mark_done(state, domain, "fqdn_resolve")
                except Exception as e:  # noqa: BLE001
                    print(f"[fqdn] resolution skipped: {e}")

        if cfg.run_salt and "salt" in ready and not self._is_done(state, domain, "salt"):
            if self._gate("salt (SerpAPI file search)"):
                from . import salt
                print("[phase1] salt")
                def _run_salt():
                    if not self.dry_run:
                        from .aspect import answer as _rm_answer, has_answer
                        if has_answer("salt_mode"):
                            _mode = str(_rm_answer("salt_mode", "basic")).lower()
                        else:
                            _mode = str(getattr(cfg, "salt_mode", "basic")).lower()
                        if _mode == "full":
                            _types = cfg.file_types
                            _sensitive = True
                        else:
                            _types = salt.BASIC_FILE_TYPES
                            _sensitive = False
                        salt.transmute_files(
                            domain, self.outdir, api_key=cfg.serpapi_key,
                            types=_types, apex_domains=[domain],
                            sensitive_dorks=_sensitive,
                            use_crawler=cfg.file_use_crawler, ledger=self.ledger,
                            provider_cfg=cfg.provider_config(),
                            proxy=self._forward_proxy())
                self._dispatch("salt", state, domain, "salt", _run_salt,
                               targets=[domain],
                               action=f"salt serpapi filetype search -d {domain} "
                                      f"(types={cfg.file_types})")

        if cfg.run_buckets and "buckets" in ready and not self._is_done(state, domain, "buckets"):
            if self._gate("buckets (GrayHatWarfare cloud storage)"):
                from . import buckets
                from .aspect import answer, has_answer
                print("[phase1] buckets (GrayHatWarfare)")
                company = self._get_company(domain)
                tier = (answer("grayhat_tier", "low")
                        if has_answer("grayhat_tier")
                        else getattr(cfg, "grayhat_tier", "low"))
                def _run_buckets():
                    buckets.transmute(domain, self.outdir, self.command_log,
                                    company=company, api_key=cfg.grayhat_api_key,
                                    file_cap_per_bucket=cfg.buckets_file_cap,
                                    tier=tier,
                                    file_prompt_threshold=getattr(cfg, "grayhat_file_prompt_threshold", 500),
                                    assume_yes=self.assume_yes,
                                    ledger=self.ledger, dry_run=self.dry_run)
                self._dispatch("buckets", state, domain, "buckets", _run_buckets,
                               targets=[domain, company],
                               action=f"grayhatwarfare buckets/files "
                                      f"keywords=[{domain}, {company}] tier={tier}")

        if cfg.run_cloud_enum and "cloud_enum" in ready and not self._is_done(state, domain, "cloud_enum"):
            if self._gate("cloud_enum (active bucket brute-force)"):
                from . import cloud_enum
                print("[phase1] cloud_enum")
                company = self._get_company(domain)
                from .aspect import answer as _rm_answer
                _ce_depth = _rm_answer("cloud_enum_depth", cfg.cloud_enum_depth)
                def _run_cloud_enum():
                    cloud_enum.transmute(domain, self.outdir, self.command_log,
                                       company=company, script=cfg.cloud_enum_script,
                                       extra=cfg.cloud_enum_extra,
                                       depth=_ce_depth,
                                       require_seeds=getattr(cfg, "cloud_enum_require_seeds", True),
                                       time_cap=getattr(cfg, "cloud_enum_time_cap", 600),
                                       dry_run=self.dry_run)
                self._dispatch("cloud_enum", state, domain, "cloud_enum", _run_cloud_enum,
                               targets=[domain, company],
                               action=f"cloud_enum -k {domain} -k {company} "
                                      f"(active multi-cloud bucket brute-force)")

        if cfg.run_trufflehog and "trufflehog" in ready and not self._is_done(state, domain, "trufflehog"):
            if self._gate("trufflehog (GitHub org secret scan)"):
                from . import github_enum
                print("[phase1] trufflehog (GitHub)")
                org = self._get_org(domain)
                if org:
                    def _run_trufflehog():
                        github_enum.run_trufflehog(
                            org, self.outdir, self.command_log,
                            token=cfg.github_token, results=cfg.trufflehog_results,
                            include_members=cfg.trufflehog_include_members,
                            include_comments=cfg.trufflehog_include_comments,
                            verify=getattr(cfg, "trufflehog_verify", False),
                            dry_run=self.dry_run)
                    self._dispatch("trufflehog", state, domain, "trufflehog",
                                   _run_trufflehog, targets=[org],
                                   action=f"trufflehog github --org={org}")
                else:
                    self._mark_done(state, domain, "trufflehog")

        if cfg.run_gitleaks and "gitleaks" in ready and not self._is_done(state, domain, "gitleaks"):
            if self._gate("gitleaks (GitHub repo clone + scan)"):
                from . import github_enum
                print("[phase1] gitleaks (GitHub)")
                org = self._get_org(domain)
                if org:
                    def _run_gitleaks():
                        github_enum.run_gitleaks(
                            org, self.outdir, self.command_log,
                            token=cfg.github_token,
                            clone_depth=cfg.gitleaks_clone_depth,
                            max_repos=cfg.gitleaks_max_repos,
                            dry_run=self.dry_run)
                    self._dispatch("gitleaks", state, domain, "gitleaks",
                                   _run_gitleaks, targets=[org],
                                   action=f"gitleaks github org={org} "
                                          f"(clone+scan, max_repos={cfg.gitleaks_max_repos})")
                else:
                    self._mark_done(state, domain, "gitleaks")

        if not cfg.run_funnelweb:
            print("[funnelweb] disabled in config (run_funnelweb=false), the only "
                  "way to skip this REQUIRED step. Skipping.")
        elif not self._is_done(state, domain, "funnelweb"):
            if "funnelweb" not in ready:
                if self.dry_run:
                    print("[funnelweb] (dry-run) REQUIRED but not ready, would "
                          "auto-install deps and run in a real run.")
                else:
                    print("[funnelweb] REQUIRED step not ready, attempting to install "
                          "missing dependencies now (this is not optional)…")
                    self._ensure_funnelweb_deps()
            from . import funnelweb
            print("[phase1] funnelweb (REQUIRED)")
            fwd_proxy = self._forward_proxy()

            fw_targets = self._funnelweb_targets(domain)

            def _run_funnelweb():
                labels = funnelweb.run_funnelweb_multi(
                    fw_targets, self.outdir, self.command_log,
                    script=cfg.funnelweb_script,
                    workers=cfg.funnelweb_workers,
                    rate_limit=cfg.funnelweb_rate_limit,
                    proxy=fwd_proxy,
                    stealth=cfg.funnelweb_stealth,
                    dry_run=self.dry_run)
                self._funnelweb_labels = labels
            self._dispatch("funnelweb", state, domain, "funnelweb",
                           _run_funnelweb, targets=fw_targets,
                           action=f"FunnelWeb.py --url (x{len(fw_targets)} webapp "
                                  f"targets, async crawler, REQUIRED)")
            if not self.dry_run:
                for label in getattr(self, "_funnelweb_labels", []):
                    report_csv = funnelweb.find_report(self.outdir, label)
                    if report_csv:
                        summary = funnelweb.ingest_report(report_csv, [label])
                        try:
                            summary.domain = label
                        except Exception:  # noqa: BLE001
                            pass
                        self.funnelweb_summaries.append(summary)

    def _funnelweb_targets(self, domain: str) -> list:
        """The webapp targets FunnelWeb crawls: the recon domain first, then urls.txt hosts."""
        targets, seen = [], set()

        def _add(u):
            u = (u or "").strip()
            if u and not u.startswith("#") and u not in seen:
                seen.add(u)
                targets.append(u)

        _add(domain)
        n_domain = len(targets)
        urls_file = self.outdir / getattr(self.cfg, "hostval_urls_file", "urls.txt")
        if urls_file.is_file():
            for line in urls_file.read_text(errors="replace").splitlines():
                _add(line)
        n_from_urls = len(targets) - n_domain
        print(f"[funnelweb] {len(targets)} webapp target(s): recon domain "
              f"'{domain}' first + {n_from_urls} from urls.txt")
        return targets or [domain]

    def _funnelweb_missing_deps(self) -> list:
        """Return the list of missing FunnelWeb python deps (import names)."""
        import importlib.util
        want = ["patchright", "aiohttp", "aiofiles", "magic"]
        return [m for m in want if importlib.util.find_spec(m) is None]

    def _ensure_funnelweb_deps(self) -> None:
        """Install FunnelWeb's dependencies."""
        import importlib, importlib.util, subprocess, sys, shutil
        pip_for = {"patchright": "patchright", "aiohttp": "aiohttp",
                   "aiofiles": "aiofiles", "magic": "python-magic"}
        missing = self._funnelweb_missing_deps()
        if missing:
            pkgs = [pip_for[m] for m in missing]
            print(f"[funnelweb] installing required deps: {', '.join(pkgs)}")
            try:
                subprocess.run([sys.executable, "-m", "pip", "install",
                                "--quiet", *pkgs], check=False)
            except Exception as e:  # noqa: BLE001
                print(f"[funnelweb] pip install error: {e}")
            importlib.invalidate_caches()

        if importlib.util.find_spec("patchright") is not None:
            try:
                print("[funnelweb] ensuring Playwright chromium is installed…")
                subprocess.run([sys.executable, "-m", "patchright", "install",
                                "chromium"], check=False)
            except Exception as e:  # noqa: BLE001
                print(f"[funnelweb] patchright browser install error: {e}")

        if importlib.util.find_spec("magic") is not None:
            try:
                import magic  # noqa: F401
                magic.Magic(mime=True)
            except Exception:
                print("[funnelweb] python-magic present but libmagic system lib "
                      "missing, attempting apt install libmagic1 (needs sudo)…")
                if shutil.which("apt") or shutil.which("apt-get"):
                    apt = shutil.which("apt-get") or shutil.which("apt")
                    for cmd in ([apt, "install", "-y", "libmagic1"],
                                ["sudo", apt, "install", "-y", "libmagic1"]):
                        try:
                            r = subprocess.run(cmd, check=False)
                            if r.returncode == 0:
                                break
                        except Exception:  # noqa: BLE001
                            continue

        still = self._funnelweb_missing_deps()
        if still:
            pkgs = [pip_for[m] for m in still]
            print(f"[funnelweb] WARNING: still missing after auto-install: "
                  f"{', '.join(pkgs)}. FunnelWeb will attempt to run anyway; if it "
                  f"fails, install manually: pip install {' '.join(pkgs)} && "
                  f"patchright install chromium && sudo apt install libmagic1")
        else:
            print("[funnelweb] all dependencies satisfied, proceeding.")

    def _run_final_stage(self) -> None:
        """Post-processing enrichment (cvemap, cache) run after all recon phases."""
        self._cvemap_hits = []
        if getattr(self.cfg, "run_shodan", True):
            try:
                from . import shodan_tool
                api_key = getattr(self.cfg, "shodan_api_key", "")
                if api_key:
                    client = (self.cfg.domains[0] if getattr(self.cfg, "domains", None)
                              else getattr(self.cfg, "engagement_name", "client"))
                    shodan_tool.collect_ondemand_scan(
                        self.outdir, api_key, client=client,
                        command_log=self.command_log,
                        ledger=getattr(self, "ledger", None))
            except Exception as e:  # noqa: BLE001
                print(f"[final:shodan-scan] collection skipped: {e}")

        if getattr(self.cfg, "run_cvemap", True):
            try:
                from . import cvemap_tool
                print("[final:cvemap] CVE lookup on ALL discovered tech "
                      "(httpx + shodan + FunnelWeb)")
                self._cvemap_hits = cvemap_tool.transmute(
                    self.outdir, self.command_log, dry_run=self.dry_run) or []
            except Exception as e:  # noqa: BLE001
                print(f"[final:cvemap] skipped: {e}")

        if getattr(self.cfg, "run_cache", True) and not self.dry_run:
            try:
                from . import reliquary as cache
                cve_ids = sorted({h.cve_id for h in self._cvemap_hits
                                  if getattr(h, "cve_id", "")})
                if not cve_ids:
                    cve_ids = self._cve_ids_from_csv()
                cache.run_cache(self.outdir, cve_ids,
                                tech_names=None,
                                enabled=True)
            except Exception as e:  # noqa: BLE001
                print(f"[final:Cache (Stockpiler Exp)] skipped: {e}")

    def _run_phase2(self, domain: str, ready: set, state: dict):
        cfg = self.cfg

        if cfg.run_mercurius and "mercurius" in ready and not self._is_done(state, domain, "mercurius"):
            if self._gate("LinkThief (LinkedIn email enumeration)"):
                from . import mercurius
                print("[LinkThief] LinkedIn email enumeration (SerpAPI)")
                business = (mercurius.conjure_business(
                                getattr(cfg, "email_business", ""))
                            if not self.dry_run else "")
                if not business and not self.dry_run and getattr(cfg, "serpapi_key", ""):
                    discovered = mercurius.unveil_company_url(
                        domain, cfg.serpapi_key, ledger=self.ledger)
                    if discovered:
                        import re as _re
                        m = _re.search(r"/company/([^/?#]+)", discovered)
                        if m:
                            business = m.group(1).replace("-", " ").strip()
                            print(f"[LinkThief] using discovered company name: "
                                  f"'{business}'")
                email_format = (mercurius.conjure_email_format(cfg.email_format)
                                if not self.dry_run else cfg.email_format)
                def _run_linkthief():
                    if business and not self.dry_run:
                        mercurius.transmute(business, domain, email_format,
                                          cfg.serpapi_key, self.outdir,
                                          ledger=self.ledger,
                                          provider_cfg=cfg.provider_config())
                self._dispatch("LinkThief", state, domain, "mercurius",
                               _run_linkthief, targets=[business or domain],
                               action=f"LinkThief serpapi q='site:linkedin.com/in "
                                      f"{business}' domain={domain} format={email_format}")

        if cfg.run_partyon and "partyon" in ready and not self._is_done(state, domain, "partyon"):
            if self._gate("partyon (breach/credential lookup)"):
                from . import partyon
                print("[phase2] partyon")
                def _run_partyon():
                    _spray = bool(getattr(cfg, "partyon_spray", False))
                    _proxy = getattr(cfg, "partyon_proxy", "") or ""
                    _seconds = getattr(cfg, "partyon_seconds", 3)
                    partyon.transmute(domain, self.outdir, self.command_log,
                                    primary_domain=self._primary_domain,
                                    script=cfg.partyon_script,
                                    api_key=cfg.dehashed_api_key,
                                    config_path=getattr(self, "_config_path", None),
                                    ledger=self.ledger, dry_run=self.dry_run,
                                    confirm_domain=False,
                                    spray=_spray, proxy=_proxy, seconds=_seconds)
                self._dispatch("partyon", state, domain, "partyon", _run_partyon,
                               targets=[domain],
                               action=f"partyon dehashed breach lookup domain={domain}")

        if cfg.run_snov and "snov" in ready and not self._is_done(state, domain, "snov"):
            if self._gate("snov"):
                from . import snov
                print("[phase2] snov")
                def _run_snov():
                    snov.transmute(domain, self.outdir, self.command_log,
                                 client_id=cfg.snov_client_id,
                                 client_secret=cfg.snov_client_secret,
                                 ledger=self.ledger, dry_run=self.dry_run)
                self._dispatch("snov", state, domain, "snov", _run_snov,
                               targets=[domain],
                               action=f"snov.io domain-search domain={domain}")

    def _prompt_resolvers_once(self) -> str:
        if self._resolvers_prompted:
            return self._resolvers_prompted
        from .aspect import is_unattended
        if is_unattended():
            self._resolvers_prompted = getattr(self.cfg, "resolvers_file", "") or ""
            return self._resolvers_prompted
        try:
            ans = input("Path to resolvers file (for subdomain resolution): ").strip()
        except EOFError:
            ans = ""
        self._resolvers_prompted = ans
        return ans
