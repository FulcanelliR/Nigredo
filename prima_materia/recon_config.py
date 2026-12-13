"""Configuration for Phase 1 (passive recon) and Phase 2 (email/breach) runs.

Centralizes the shared keys/paths multiple tools need, so they aren't prompted
per-tool or hardcoded. Loads from a JSON file; anything omitted falls back to
env vars or sane defaults. Secrets prefer env vars over the file.

AUDIT NOTES:
  - BACKWARD-COMPAT: fields are read at call sites with getattr(cfg, "x", default),
    so an OLD config.json missing newer fields still loads and runs, the new
    fields just take their defaults. Don't assume every field exists on every
    loaded config; that's why callers use getattr, not cfg.x directly.
  - CREDIT CAPS: the *_credit_cap fields default to None = UNCAPPED (full
    coverage). They're an opt-in ceiling, not a default limit. The APIs cap their
    own spend server-side; these only add a local stop if the operator sets one.
  - DEFAULTS ARE SAFE-BY-DEFAULT: loud/aggressive behavior is off or conservative
    unless consciously raised (e.g. shodan host-lookup off, nuclei rate low).
"""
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
    snov_client_id: str = ""
    snov_client_secret: str = ""
    grayhat_api_key: str = ""
    grayhat_tier: str = "low"
    grayhat_file_prompt_threshold: int = 500
    run_shodan: bool = True
    shodan_api_key: str = ""
    cvemap_api_key: str = ""
    shodan_use_host_lookup: bool = False
    shodan_ondemand_scan: bool = False
    shodan_host_lookup_cap: int = 50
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
    dnstwist_whois_backfill_cap: int = 100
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
    run_fileenum: bool = True
    run_emailenum: bool = True
    run_partyon: bool = True
    run_snov: bool = True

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
    fileenum_mode: str = "basic"

    run_buckets: bool = True
    buckets_file_cap: int = 1000
    run_cloud_enum: bool = True
    cloud_enum_script: str = "cloud_enum.py"

    snov_credit_cap: "int | None" = None
    grayhat_credit_cap: "int | None" = None
    shodan_credit_cap: "int | None" = None
    serpapi_credit_cap: "int | None" = None
    dehashed_credit_cap: "int | None" = None
    cloud_enum_extra: list[str] = field(default_factory=list)
    cloud_enum_depth: str = "normal"
    ferox_mode: str = "w"
    ferox_wordlist_size: str = "m"
    ferox_custom_wordlist: str = ""
    ffuf_wordlist_size: str = "m"
    run_trufflehog: bool = True
    run_gitleaks: bool = True
    trufflehog_results: str = "verified,unknown,unverified"
    trufflehog_include_members: bool = False
    trufflehog_include_comments: bool = False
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
        self.snov_client_id = os.getenv("SNOV_CLIENT_ID", self.snov_client_id)
        self.snov_client_secret = os.getenv("SNOV_CLIENT_SECRET", self.snov_client_secret)
        self.grayhat_api_key = os.getenv("GRAYHAT_API_KEY", self.grayhat_api_key)
        self.shodan_api_key = os.getenv("SHODAN_API_KEY", self.shodan_api_key)
        self.cvemap_api_key = os.getenv("PDCP_API_KEY", self.cvemap_api_key)
        self.github_token = os.getenv("GITHUB_TOKEN", self.github_token)
        self.dehashed_api_key = os.getenv("DEHASHED_API_KEY", self.dehashed_api_key)

    @classmethod
    def load(cls, path: str | Path) -> "ReconConfig":
        data = json.loads(Path(path).read_text())
        import dataclasses
        valid = {f.name for f in dataclasses.fields(cls)}
        if "run_dehashed" in data and "run_partyon" not in data:
            data["run_partyon"] = data.pop("run_dehashed")
            print("[config] migrated 'run_dehashed' -> 'run_partyon'")
        cross = set()
        try:
            from .config import Config as _C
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

    def dump(self, path: str | Path, redact_env_secrets: bool = False) -> None:
        """Serialize to JSON. With redact_env_secrets=True, blank any secret whose
        value is ALSO present in the environment, so a key kept only in env never
        lands in a per-client config on disk; load() re-injects it from env via
        resolve_secrets(). A secret set only in the file is left intact."""
        data = asdict(self)
        if redact_env_secrets:
            secret_env = {
                "serpapi_key": "SERPAPI_KEY",
                "snov_client_id": "SNOV_CLIENT_ID",
                "snov_client_secret": "SNOV_CLIENT_SECRET",
                "grayhat_api_key": "GRAYHAT_API_KEY",
                "shodan_api_key": "SHODAN_API_KEY",
                "cvemap_api_key": "PDCP_API_KEY",
                "github_token": "GITHUB_TOKEN",
                "dehashed_api_key": "DEHASHED_API_KEY",
            }
            for field, env in secret_env.items():
                if os.getenv(env):
                    data[field] = ""
        Path(path).write_text(json.dumps(data, indent=2))

    def config_keys(self) -> dict:
        """Map of credential env-var names -> values, for the preflight check.
        Also carries the funnelweb script path so preflight can locate it."""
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

def load_domains(path: str | Path) -> list[str]:
    """Read domains.txt: one apex domain per line, '#' comments allowed.
    Tolerates multiple domains on a single line separated by commas and/or spaces
    (e.g. a hand-entered 'domain1.com, domain2.com'), each is split out so it runs
    and is saved separately, instead of the whole line becoming one bad 'domain'
    that breaks subfinder (subfinder -d "domain1.com, domain2.com")."""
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
