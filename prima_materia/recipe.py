"""Configuration for Phase 1 (passive recon) and Phase 2 (email/breach) runs."""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field, asdict
from pathlib import Path

@dataclass
class ReconConfig:
    domains_file: str = "domains.txt"
    output_dir: str = "recon_results"
    engagement_name: str = "engagement"

    serpapi_key: str = ""
    tavily_key: str = ""
    brave_key: str = ""
    searxng_url: str = ""
    serper_key: str = ""
    exa_key: str = ""
    parallel_key: str = ""
    firecrawl_key: str = ""
    tinyfish_key: str = ""
    search_provider: str = ""
    snov_client_id: str = ""
    snov_client_secret: str = ""
    grayhat_api_key: str = ""
    grayhat_tier: str = "low"
    grayhat_file_prompt_threshold: int = 500
    run_shodan: bool = True
    shodan_api_key: str = ""
    shodan_use_host_lookup: bool = False
    shodan_ondemand_scan: bool = False
    shodan_host_lookup_cap: int = 50
    securitytrails_api_key: str = ""
    virustotal_api_key: str = ""
    github_token: str = ""
    github_org: str = ""
    company: str = ""

    partyon_script: str = "PartyOn.py"
    dehashed_api_key: str = ""
    partyon_seconds_min: int = 3
    partyon_spray: bool = False
    partyon_proxy: str = ""
    partyon_seconds: int = 3
    resolvers_file: str = "resolvers.txt"
    dkim_wordlist: str = ""

    run_dnsrecon: bool = True
    run_dnstwist: bool = True
    dnstwist_whois: bool = False
    dnstwist_backfill: bool = True
    dnstwist_whois_delay: float = 2.0
    run_subdomains: bool = True
    run_takeover: bool = True
    run_submutate: bool = True
    submutate_max_words: int = 40
    submutate_max_candidates: int = 5000
    follow_same_host_redirects: bool = False
    forward_proxy: str = ""
    run_cvemap: bool = True
    run_cache: bool = True
    run_fqdn_resolve: bool = True
    dnsrecon_lifetime: float = 10.0
    run_dkim: bool = True
    run_record_audit: bool = True
    run_email_identity: bool = True
    run_asnmap: bool = True
    run_origin: bool = True
    iptoasn_dataset: str = ""
    asnmap_drop_cdn: bool = True
    origin_validate: bool = False
    origin_max_candidates: int = 40
    run_salt: bool = True
    run_mercurius: bool = True
    run_partyon: bool = True
    run_snov: bool = True
    run_ram: bool = False
    ram_provider: str = "auto"
    ram_proxy: str = ""
    ram_lockout: int = 1
    ram_wait_min: int = 15
    ram_rate: int = 10
    ram_pause: float = 0.25
    ram_binary: str = "ram"

    email_format: str = "{f}{last}"
    email_business: str = ""
    file_types: list[str] = field(default_factory=lambda: [
        "pdf", "docx", "doc", "xlsx", "xls", "pptx", "ppt", "csv", "txt", "rtf", "odt",
        "bak", "old", "backup", "swp", "tar", "zip", "rar", "7z", "gz", "tgz",
        "env", "config", "conf", "cfg", "ini", "yaml", "yml", "json", "xml",
        "sql", "db", "sqlite", "mdb", "accdb",
        "log", "key", "pem", "p12", "pfx", "crt", "cer", "asc",
        "properties", "htpasswd", "git",
    ])
    file_use_crawler: bool = True
    salt_mode: str = "basic"

    run_buckets: bool = True
    buckets_file_cap: int = 1000
    run_cloud_enum: bool = True
    cloud_enum_script: str = "cloud_enum.py"

    # Per-API credit ceilings, ON by default so an unconfigured run cannot
    # overrun on cost. TODO: set each to the provider's real free/paid-tier
    # limit; these are conservative placeholders. The operator sets a per-client
    # budget in the interview (enter a number), or skips to keep the default.
    snov_credit_cap: "int | None" = 100
    grayhat_credit_cap: "int | None" = 100
    shodan_credit_cap: "int | None" = 100
    serpapi_credit_cap: "int | None" = 100
    dehashed_credit_cap: "int | None" = 100
    # What to do when a paid step WOULD cross its cap: decline (default, safe),
    # approve (spend over anyway), or prompt (ask, timing out to declined).
    over_cap_policy: str = "decline"
    over_cap_prompt_timeout: int = 120
    cloud_enum_extra: list[str] = field(default_factory=list)
    # quick by default (fast, no mutations); bump to normal/full per run if needed.
    cloud_enum_depth: str = "quick"
    # Only run cloud_enum when recon actually harvested cloud/storage seed names
    # (or a company is set); otherwise skip, so this pure brute-forcer never runs
    # on nothing. Set false to always run when the stage is enabled.
    cloud_enum_require_seeds: bool = True
    # Hard wall-clock cap (seconds) per cloud_enum run; 0 disables the cap.
    cloud_enum_time_cap: int = 600
    ferox_mode: str = "w"
    ferox_wordlist_size: str = "m"
    ferox_custom_wordlist: str = ""
    ffuf_wordlist_size: str = "m"
    run_trufflehog: bool = True
    run_gitleaks: bool = True
    trufflehog_results: str = "verified,unknown,unverified"
    trufflehog_include_members: bool = False
    trufflehog_include_comments: bool = False
    # OFF by default: verification sends the candidate secret to its provider to
    # confirm it works, which is an active use of someone's credential against a
    # third party. Leave False to report CANDIDATES only; set True ONLY for a
    # confirmed-client org you are authorized to test live.
    trufflehog_verify: bool = False
    gitleaks_clone_depth: int = 0
    gitleaks_max_repos: int = 0
    run_funnelweb: bool = True
    funnelweb_script: str = "FunnelWeb.py"
    funnelweb_workers: int = 0
    funnelweb_rate_limit: float = 0.0
    funnelweb_stealth: bool = False

    def resolve_secrets(self) -> None:
        """Let env vars override file values for secrets."""
        self.serpapi_key = os.getenv("SERPAPI_KEY", self.serpapi_key)
        self.tavily_key = os.getenv("TAVILY_API_KEY", self.tavily_key)
        self.brave_key = os.getenv("BRAVE_API_KEY", self.brave_key)
        self.searxng_url = os.getenv("SEARXNG_URL", self.searxng_url)
        self.serper_key = os.getenv("SERPER_API_KEY", self.serper_key)
        self.exa_key = os.getenv("EXA_API_KEY", self.exa_key)
        self.parallel_key = os.getenv("PARALLEL_API_KEY", self.parallel_key)
        self.firecrawl_key = os.getenv("FIRECRAWL_API_KEY", self.firecrawl_key)
        self.tinyfish_key = os.getenv("TINYFISH_API_KEY", self.tinyfish_key)
        self.snov_client_id = os.getenv("SNOV_CLIENT_ID", self.snov_client_id)
        self.snov_client_secret = os.getenv("SNOV_CLIENT_SECRET", self.snov_client_secret)
        self.grayhat_api_key = os.getenv("GRAYHAT_API_KEY", self.grayhat_api_key)
        self.shodan_api_key = os.getenv("SHODAN_API_KEY", self.shodan_api_key)
        self.securitytrails_api_key = os.getenv("SECURITYTRAILS_API_KEY", self.securitytrails_api_key)
        self.virustotal_api_key = os.getenv("VIRUSTOTAL_API_KEY", self.virustotal_api_key)
        self.github_token = os.getenv("GITHUB_TOKEN", self.github_token)
        self.dehashed_api_key = os.getenv("DEHASHED_API_KEY", self.dehashed_api_key)

    def provider_config(self):
        """Build the shared search-provider config for file + email enum: the
        operator's chosen provider preferred (search_provider), otherwise auto by
        whichever key is set, with fallback to the rest."""
        from . import oracle as _orc
        order = None
        if self.search_provider:
            order = (self.search_provider, *[p for p in _orc.DEFAULT_ORACLES
                                             if p != self.search_provider])
        return _orc.OracleConfig(serpapi_key=self.serpapi_key,
                                  tavily_key=self.tavily_key, brave_key=self.brave_key,
                                  searxng_url=self.searxng_url,
                                  serper_key=self.serper_key, exa_key=self.exa_key,
                                  parallel_key=self.parallel_key,
                                  firecrawl_key=self.firecrawl_key,
                                  tinyfish_key=self.tinyfish_key, order=order)

    @classmethod
    def load(cls, path: str | Path) -> "ReconConfig":
        data = json.loads(Path(path).read_text())
        import dataclasses
        valid = {f.name for f in dataclasses.fields(cls)}
        if "run_dehashed" in data and "run_partyon" not in data:
            data["run_partyon"] = data.pop("run_dehashed")
            print("[config] migrated 'run_dehashed' -> 'run_partyon'")
        if "run_fileenum" in data and "run_salt" not in data:
            data["run_salt"] = data.pop("run_fileenum")
            print("[config] migrated 'run_fileenum' -> 'run_salt'")
        if "fileenum_mode" in data and "salt_mode" not in data:
            data["salt_mode"] = data.pop("fileenum_mode")
            print("[config] migrated 'fileenum_mode' -> 'salt_mode'")
        cross = set()
        try:
            from .canon import Config as _C
            cross = {f.name for f in dataclasses.fields(_C)}
        except Exception:  # noqa: BLE001
            pass
        unknown = [k for k in data if k not in valid and k not in cross]
        if unknown:
            print(f"[config] ignoring {len(unknown)} unrecognized key(s) in "
                  f"{Path(path).name}: {', '.join(unknown)}")
        clean = {k: v for k, v in data.items() if k in valid}
        cfg = cls(**clean)
        cfg.resolve_secrets()
        return cfg

    def dump(self, path: str | Path, redact_env_secrets: bool = False,
             preserve_extra: dict | None = None) -> None:
        """Serialize to JSON. With redact_env_secrets=True, blank any secret whose
        value is ALSO present in the environment, so a key kept only in env never
        lands in a per-client config on disk; load() re-injects it from env via
        resolve_secrets(). A secret set only in the file is left intact.

        preserve_extra carries keys this dataclass does NOT own (the phase-0
        `Config` scan knobs: feroxbuster_depth, nuclei_rate_limit, sweep/deep, ...)
        so a per-client config round-tripped through ReconConfig keeps them for
        Config.load to read. Keys this dataclass owns always win (never overridden
        by preserve_extra), so a secret can't be reintroduced through it."""
        data = asdict(self)
        if redact_env_secrets:
            secret_env = {
                "serpapi_key": "SERPAPI_KEY",
                "tavily_key": "TAVILY_API_KEY",
                "brave_key": "BRAVE_API_KEY",
                "serper_key": "SERPER_API_KEY",
                "exa_key": "EXA_API_KEY",
                "parallel_key": "PARALLEL_API_KEY",
                "firecrawl_key": "FIRECRAWL_API_KEY",
                "tinyfish_key": "TINYFISH_API_KEY",
                "snov_client_id": "SNOV_CLIENT_ID",
                "snov_client_secret": "SNOV_CLIENT_SECRET",
                "grayhat_api_key": "GRAYHAT_API_KEY",
                "shodan_api_key": "SHODAN_API_KEY",
                "securitytrails_api_key": "SECURITYTRAILS_API_KEY",
                "virustotal_api_key": "VIRUSTOTAL_API_KEY",
                "github_token": "GITHUB_TOKEN",
                "dehashed_api_key": "DEHASHED_API_KEY",
            }
            for field, env in secret_env.items():
                if os.getenv(env):
                    data[field] = ""
        if preserve_extra:
            for k, v in preserve_extra.items():
                if k not in data:
                    data[k] = v
        Path(path).write_text(json.dumps(data, indent=2))

    def config_keys(self) -> dict:
        """Map of credential env-var names to values for the preflight check."""
        return {
            "SERPAPI_KEY": self.serpapi_key,
            "SNOV_CLIENT_ID": self.snov_client_id,
            "SNOV_CLIENT_SECRET": self.snov_client_secret,
            "GRAYHAT_API_KEY": self.grayhat_api_key,
            "GITHUB_TOKEN": self.github_token,
            "funnelweb_script": self.funnelweb_script,
            "funnelweb_stealth": self.funnelweb_stealth,
            "cloud_enum_script": self.cloud_enum_script,
            "partyon_script": self.partyon_script,
            "DEHASHED_API_KEY": self.dehashed_api_key,
        }

def imbibe_domains(path: str | Path) -> list[str]:
    """Read domains.txt: one apex domain per line, comma/space separated allowed."""
    out: list[str] = []
    for raw in Path(path).read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        for tok in line.replace(",", " ").split():
            tok = tok.strip().rstrip(".").lower()
            if tok:
                out.append(tok)
    seen, uniq = set(), []
    for d in out:
        if d not in seen:
            seen.add(d)
            uniq.append(d)
    return uniq
