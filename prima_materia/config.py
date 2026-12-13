"""Configuration layer for the recon pipeline.

Everything tunable per-engagement lives here so scan logic never needs editing.
Load from a JSON file; anything omitted falls back to sensible external-engagement
defaults.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from pathlib import Path

@dataclass
class PhaseParams:
    """nmap parameters for a single scan phase."""
    min_rate: int = 300
    max_retries: int = 4
    max_rtt_timeout: str = "3000ms"
    host_timeout: str = "90m"
    timing_template: int = 3
    extra_args: list[str] = field(default_factory=list)

@dataclass
class Config:
    scope_file: str = "scope.txt"
    targets_file: str = "targets.txt"

    output_dir: str = "results"
    engagement_name: str = "engagement"

    stack_ack: bool = False
    stack_fin: bool = False
    stack_null: bool = False
    stack_xmas: bool = False
    defeat_rst_ratelimit: bool = True

    sweep_ports: str = "--top-ports 1000"
    sweep_service_detection: bool = True
    sweep: PhaseParams = field(default_factory=lambda: PhaseParams(
        min_rate=150, max_retries=0, max_rtt_timeout="5000ms", host_timeout="0",
        timing_template=2,
    ))

    deep: PhaseParams = field(default_factory=lambda: PhaseParams(
        min_rate=100, max_retries=6, max_rtt_timeout="5000ms", host_timeout="0",
        timing_template=2,
    ))
    deep_service_detection: bool = True
    deep_default_scripts: bool = True
    deep_os_detection: bool = False
    deep_scan_type: str = "-sT"

    ack_phase_enabled: bool = False
    ack_filtered_threshold: int = 10
    udp_phase_enabled: bool = False
    udp_ports: str = "53,67,123,161,500"

    treat_no_open_as_dead: bool = True
    pn: bool = True

    probe_connect_timeout: int = 6
    probe_max_time: int = 15

    nuclei_enabled: bool = True
    nuclei_rate_limit: int = 3
    reconcile_nessus_ports: bool = True
    reconcile_version_intensity: int = 7
    reconcile_timeout: int = 700
    honeypot_qmark_threshold: int = 7
    nuclei_max_rate_limit: int = 3
    nuclei_scan_strategy: str = ""
    nuclei_extra: list[str] = field(default_factory=list)
    feroxbuster_enabled: bool = True
    feroxbuster_words_wordlist: str = "/usr/share/seclists/Discovery/Web-Content/raft-large-words-lowercase.txt"
    feroxbuster_files_wordlist: str = "/usr/share/seclists/Discovery/Web-Content/raft-large-files-lowercase.txt"
    feroxbuster_threads: int = 10
    feroxbuster_depth: int = 3
    feroxbuster_rate_limit: int = 20
    feroxbuster_rate_mode: str = "auto_tune_capped"
    feroxbuster_scan_limit: int = 2
    feroxbuster_progress_interval: int = 30
    feroxbuster_parallel: int = 10
    feroxbuster_extensions: str = "php,html,txt,asp,aspx,jsp,json"
    feroxbuster_status_codes: str = "200,204,301,302,307,308,401,403,405,500"
    ffuf_enabled: bool = True
    ffuf_wordlist: str = "/usr/share/seclists/Discovery/Web-Content/raft-large-directories.txt"
    ffuf_wordlist_size: str = "m"
    ferox_mode: str = "w"
    ferox_wordlist_size: str = "m"
    ferox_custom_wordlist: str = ""
    ffuf_words_wordlist: str = "/usr/share/seclists/Discovery/Web-Content/raft-large-directories.txt"
    ffuf_files_wordlist: str = "/usr/share/seclists/Discovery/Web-Content/raft-large-files-lowercase.txt"
    ffuf_extensions: str = "php,html,txt,asp,aspx,jsp,json"
    ffuf_dirs_only: bool = True
    ffuf_progress_interval: int = 30
    forward_proxy: str = ""
    ffuf_match_codes: str = "200,204,301,302,307,308,401,403,405,500"
    ffuf_threads: int = 3
    ffuf_rate: int = 0
    ffuf_extra: list[str] = field(default_factory=list)
    ffuf_feed_feroxbuster: bool = True
    resolvers_file: str = "resolvers.txt"
    discovery_before_scan: bool = True
    run_subdomains: bool = True
    run_takeover: bool = True
    run_submutate: bool = True
    run_fqdn_resolve: bool = True
    hostval_enabled: bool = True
    hostval_urls_file: str = "urls.txt"
    hostval_403_file: str = "403.txt"
    hostval_no_probe: bool = False
    hostval_ports: str = ""
    hostval_jobs: int = 5
    hostval_is_scan_authority: bool = True
    fqdn_resolve_on_scan_path: bool = False
    hostval_timeout: int = 10
    submutate_max_words: int = 40
    submutate_max_candidates: int = 5000
    feroxbuster_extra: list[str] = field(default_factory=list)
    testssl_enabled: bool = True
    testssl_jsonfile: bool = True
    testssl_csvfile: bool = True
    testssl_phone_out: bool = False
    testssl_add_ca: str = ""
    testssl_extra: list[str] = field(default_factory=list)

    @classmethod
    def load(cls, path: str | Path) -> "Config":
        import dataclasses
        data = json.loads(Path(path).read_text())

        def _clean(d, klass, label):
            valid = {f.name for f in dataclasses.fields(klass)}
            cross = set()
            try:
                from .recon_config import ReconConfig as _RC
                cross = {f.name for f in dataclasses.fields(_RC)}
            except Exception:  # noqa: BLE001
                pass
            unknown = [k for k in d if k not in valid and k not in cross]
            if unknown:
                print(f"[config] ignoring {len(unknown)} unrecognized key(s) in "
                      f"{label}: {', '.join(unknown)}")
            return {k: v for k, v in d.items() if k in valid}

        sweep_d = data.pop("sweep", None)
        deep_d = data.pop("deep", None)
        sweep = PhaseParams(**_clean(sweep_d, PhaseParams, "sweep")) if sweep_d else PhaseParams()
        deep = PhaseParams(**_clean(deep_d, PhaseParams, "deep")) if deep_d else PhaseParams()
        cfg = cls(**_clean(data, cls, Path(path).name))
        cfg.sweep = sweep
        cfg.deep = deep
        return cfg

    def dump(self, path: str | Path) -> None:
        Path(path).write_text(json.dumps(asdict(self), indent=2))
