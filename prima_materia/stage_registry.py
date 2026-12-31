# nigredo, a two-engine recon and active-scan orchestrator for authorized
# penetration testing.
# Copyright (C) 2026 Fulcanelli Rosetta
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, either version 3 of the License, or (at your option) any
# later version. It is distributed WITHOUT ANY WARRANTY; see the GNU AGPL for
# details <https://www.gnu.org/licenses/>.
"""Declarative registry of every tool/stage."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Stage:
    """One tool/stage, described declaratively."""
    key: str                       # stable identifier, matches menu/preflight
    engine: str                    # "phase0" | "recon1" | "recon2" | "final"
    label: str                     # human description for menus/logs
    run_flag: str | None           # config attr that toggles it, None = always
    active: bool                   # True = sends packets to the client
    produces: tuple[str, ...] = ()  # artifact tokens this stage emits
    requires: tuple[str, ...] = ()  # artifacts without which it does no useful work
    needs_inputs: tuple[str, ...] = ()  # human/config inputs it needs
    note: str = ""                 # soft inputs / scope caveats, for humans


# The canonical stages, in default full-run execution order.
STAGES: tuple[Stage, ...] = (
    # ---- Phase 0 backbone + discovery pre-pass -------------------------------
    Stage("nmap", "phase0", "nmap staged sweep + deep scan", None, True,
          produces=("nmap_results",), needs_inputs=("targets_or_scope",),
          note="Always runs when nmap is present; the active-scan backbone. "
               "Scope is enforced by ScopeGuard.filter_targets before any packet."),
    Stage("subdomains", "recon1", "subfinder|shuffledns|dnsx subdomain enum",
          "run_subdomains", False, produces=("subdomains",),
          needs_inputs=("domains", "resolvers"),
          note="Runs in the discovery pre-pass before Phase 0 host validation in "
               "the full chain; OSINT, not scope-gated."),
    Stage("host_validation", "phase0", "WebGet: correlate targets+subs -> urls.txt",
          "hostval_enabled", True, produces=("urls", "403"),
          needs_inputs=("targets_or_scope",),
          note="Soft input: discovered subdomains when present, else IP-only. "
               "Its IP spine is targets.txt, so it cannot widen scope."),
    Stage("shodan", "phase0", "Shodan enrichment (InternetDB free / host-lookup)",
          "run_shodan", False, produces=("shodan", "tech"),
          needs_inputs=("shodan_api_key",),
          note="Queries Shodan (3rd party), not the client; operates on in-scope "
               "IPs only. Contributes CPE signals to `tech`."),
    Stage("httpx", "phase0", "httpx HTTP prober + tech/CDN fingerprint",
          "httpx_enabled", True, produces=("httpx", "tech"), requires=("urls",)),
    Stage("katana", "phase0", "katana crawler", "katana_enabled", True,
          produces=("katana",), requires=("urls",)),
    Stage("gau", "phase0", "gau passive historical URL mining", "gau_enabled",
          False, produces=("gau",), needs_inputs=("domains",),
          note="Mines public archives for the recon domain(s), not the client."),
    Stage("candidate_gen", "phase0",
          "cross-signal candidate wordlist generation (feeds ffuf/feroxbuster)",
          "candidate_gen_enabled", True, produces=("candidates",), requires=("urls",),
          note="Opt-in layer (candidate_gen_enabled, default OFF). Mines katana/gau "
               "crawl paths + query params and FunnelWeb JS endpoints per host, ranks "
               "them, and feeds the candidates into ffuf and feroxbuster. First-party "
               "+ scope-gated; output bounded by candidate_per_host_cap / "
               "candidate_per_hit_cap. Augments content discovery, not a standalone "
               "external tool, so it is not offered in the single-tool menu."),
    Stage("nuclei", "phase0", "nuclei web vuln templates", "nuclei_enabled", True,
          produces=("nuclei",), requires=("urls",),
          note="Takeover pass runs on a broader pool; the full pass needs urls.txt."),
    Stage("ffuf", "phase0", "ffuf calibrated content discovery", "ffuf_enabled",
          True, produces=("ffuf_hits",), requires=("urls",)),
    Stage("feroxbuster", "phase0", "feroxbuster recursive content discovery",
          "feroxbuster_enabled", True, produces=("feroxbuster", "403"),
          requires=("urls",),
          note="Soft input: ffuf_hits when ffuf_feed_feroxbuster is on; degrades "
               "to the url pool without them."),
    Stage("nomore403", "phase0", "nomore403 403-bypass testing", "nomore403_enabled",
          True, produces=("nomore403",), requires=("403",)),
    Stage("testssl", "phase0", "testssl.sh TLS audit", "testssl_enabled", True,
          produces=("testssl",),
          note="No hard requirement: builds its endpoint list from urls.txt https "
               "endpoints AND/OR the nmap classifier's non-web TLS ports, so it "
               "runs from a web pool or an nmap scan, and no-ops when neither "
               "exists."),
    Stage("sns", "phase0", "SNS IIS short-name check", "sns_enabled", True,
          produces=("sns",), requires=("urls",)),
    Stage("sshaudit", "phase0", "ssh-audit SSH algorithm audit", "sshaudit_enabled",
          True, produces=("sshaudit",), requires=("nmap_results",),
          note="SSH endpoints come from nmap services (+ Nessus when seeded)."),
    Stage("apispec", "phase0", "OpenAPI/Swagger spec discovery + endpoint parse",
          "apispec_enabled", True, produces=("apispec",), requires=("urls",),
          note="Fetches common spec paths on the in-scope pool, saves any spec "
               "found (feeds apiroute's corpus) and parses its documented "
               "endpoints. Runs before apiroute so apiroute replays real routes."),
    Stage("graphql", "phase0", "GraphQL introspection schema enumeration",
          "graphql_enabled", True, produces=("graphql",), requires=("urls",),
          note="POSTs a standard introspection query to common GraphQL paths on "
               "the in-scope pool; records the schema when introspection is open."),
    Stage("apiroute", "phase0", "API-route replay from OpenAPI corpus (anomaly-scored)",
          "apiroute_enabled", True, produces=("apiroute",), requires=("urls",),
          note="Corpus = routes parsed from discovered OpenAPI/Swagger specs (incl. "
               "those the apispec stage saved) UNIONed with a bundled seed. Active: "
               "replays only against WebGet's in-scope urls.txt pool."),
    Stage("vhostfinder", "phase0", "virtual-host discovery (Host-header + TLS-SNI fuzz)",
          "vhostfinder_enabled", True, produces=("vhostfinder",), requires=("urls",),
          note="Candidate vhosts = discovered subdomains + in-scope hostnames (+ "
               "optional wordlist/rDNS). Active: probes only in-scope endpoints; "
               "connects by raw socket, so the HTTP forward proxy does not apply. "
               "A catch-all server yields zero findings (dynamic-baseline guard)."),
    Stage("favicon", "phase0", "favicon-hash pivot (httpx -favicon -> Shodan query)",
          "favicon_enabled", True, produces=("favicon",), requires=("urls",),
          note="Fetches /favicon.ico from the in-scope pool and records the mmh3 "
               "hash + the http.favicon.hash: Shodan query for operator pivoting."),
    Stage("nuclei_network", "phase0", "nuclei -type tcp pass on auth_surface services",
          "nuclei_network_enabled", True, produces=("nuclei_network",),
          requires=("nmap_results",),
          note="Runs nuclei's TCP-protocol templates against the classifier's "
               "auth_surface class (ftp/ssh/ldap/rdp/smb/sql/mongo/redis/vnc). "
               "Active: in-scope nmap services only. Raw TCP, no forward proxy."),
    Stage("apiproto", "phase0", "SOAP/WSDL + OData + JSON-RPC parse; native-gRPC flag",
          "apiproto_enabled", True, produces=("apiproto",), requires=("urls",),
          note="Parses the non-REST API protocols (SOAP/OData/JSON-RPC) on the "
               "in-scope pool; also FLAGS (never probes) likely native-gRPC ports "
               "from the nmap services. Soft input: nmap_results for the gRPC flag."),
    # ---- Recon phase 1 (passive discovery, not scope-gated) ------------------
    Stage("takeover", "recon1", "subdomain takeover (nuclei takeover templates)",
          "run_takeover", False, produces=("takeover",), requires=("subdomains",)),
    Stage("submutate", "recon1", "subdomain mutations", "run_submutate", False,
          produces=("submutate",), needs_inputs=("resolvers",),
          note="Uses discovered subdomain vocabulary when present; works from the "
               "domain otherwise, so not modeled as a hard requirement."),
    Stage("fqdn_resolve", "recon1", "FQDN<->IP 2-of-3 confirmation", "run_fqdn_resolve",
          False, produces=("fqdn_pairs",), requires=("subdomains",),
          note="Consumes the dnsx resolution produced by the subdomains stage."),
    Stage("dnsrecon", "recon1", "dnsrecon DNS records", "run_dnsrecon", False,
          produces=("dnsrecon",), needs_inputs=("domains",)),
    Stage("dnstwist", "recon1", "dnstwist look-alike domains", "run_dnstwist", False,
          produces=("dnstwist",), needs_inputs=("domains",)),
    Stage("dkim", "recon1", "DKIM selector brute", "run_dkim", False,
          produces=("dkim",), needs_inputs=("domains",)),
    Stage("record_audit", "recon1",
          "DNS/email record vuln audit (DKIM key size, SPF, DMARC, DNSSEC, CAA, MTA-STS)",
          "run_record_audit", False, produces=("record_audit",),
          needs_inputs=("domains",),
          note="Passive lookups of public records only, so not scope-gated. Soft "
               "inputs: the dkim stage's discovered keys and dnsrecon's AXFR result "
               "when present; otherwise it does its own lookups. Also writes the "
               "B.7 mail+identity provider fingerprint + spoofability sidecar."),
    Stage("asnmap", "recon1", "ASN -> netblock discovery (asnmap / keyless iptoasn)",
          "run_asnmap", False, produces=("asn_netblocks",), needs_inputs=("domains",),
          note="DISCOVERY != SCOPE: netblocks are RECORDED, never auto-scanned. "
               "Sends zero packets to the client (resolves + reads public ASN data). "
               "asnmap when a PDCP key is present, else the keyless iptoasn dataset."),
    Stage("origin", "recon1", "WAF/CDN origin-IP discovery (crt.sh + InternetDB, keyless)",
          "run_origin", False, produces=("origins",), needs_inputs=("domains",),
          note="DISCOVERY != SCOPE: candidate origins are RECORDED, never auto-scanned. "
               "crt.sh SANs + InternetDB; optional one-shot curl --resolve validation "
               "is the only client-bound request and is off by default."),
    Stage("salt", "recon1", "file/metadata enumeration (SerpAPI)", "run_salt",
          False, produces=("salt",), needs_inputs=("domains", "serpapi_key")),
    Stage("buckets", "recon1", "GrayHatWarfare cloud storage", "run_buckets", False,
          produces=("buckets",),
          needs_inputs=("domains", "company", "grayhat_api_key")),
    Stage("cloud_enum", "recon1", "active cloud bucket brute-force", "run_cloud_enum",
          False, produces=("cloud_enum",), needs_inputs=("domains", "company")),
    Stage("trufflehog", "recon1", "GitHub org secret scan", "run_trufflehog", False,
          produces=("trufflehog",), needs_inputs=("github_org", "github_token")),
    Stage("gitleaks", "recon1", "GitHub repo clone + secret scan", "run_gitleaks",
          False, produces=("gitleaks",), needs_inputs=("github_org", "github_token")),
    Stage("funnelweb", "recon1", "FunnelWeb web-app crawler", "run_funnelweb", True,
          produces=("funnelweb", "tech"), needs_inputs=("domains",),
          note="Sends packets to the client web app, but its pool is the recon "
               "domain + urls.txt (in-scope by construction), not the ScopeGuard "
               "target list. Uses urls.txt when present, else the domain alone."),
    # ---- Recon phase 2 (email / breach) --------------------------------------
    Stage("mercurius", "recon2", "LinkThief LinkedIn email enumeration", "run_mercurius",
          False, produces=("mercurius",), needs_inputs=("domains", "serpapi_key")),
    Stage("partyon", "recon2", "PartyOn breach/credential lookup (DeHashed)",
          "run_partyon", False, produces=("partyon",),
          needs_inputs=("domains", "dehashed_api_key"),
          note="Full mode additionally fires a credential spray at the client; "
               "that is a separate opt-in, not part of the default lookup."),
    Stage("snov", "recon2", "SnovFall domain email discovery", "run_snov", False,
          produces=("snov",),
          needs_inputs=("domains", "snov_client_id", "snov_client_secret")),
    # ---- Final stage (post-processing enrichment, needs the full picture) ----
    Stage("cvemap", "final", "CVE lookup on discovered tech (vulnx)", "run_cvemap",
          False, produces=("cve_ids",), requires=("tech",),
          note="Consumes the union of tech signals from httpx + shodan + funnelweb."),
    Stage("cache", "final", "public PoC exploit lookup (poc-in-github)", "run_cache",
          False, produces=("cache",), requires=("cve_ids",)),
)

_BY_KEY: dict[str, Stage] = {s.key: s for s in STAGES}
DEFAULT_ORDER: tuple[str, ...] = tuple(s.key for s in STAGES)


# --------------------------------------------------------------------------- #
# Lookups
# --------------------------------------------------------------------------- #
def get(key: str) -> Stage:
    """Return the Stage for `key`."""
    return _BY_KEY[key]


def all_stages() -> tuple[Stage, ...]:
    return STAGES


def keys() -> list[str]:
    return list(DEFAULT_ORDER)


def stages_for_engine(engine: str) -> list[Stage]:
    return [s for s in STAGES if s.engine == engine]


def producers_of(artifact: str) -> list[str]:
    """Return stage keys that emit `artifact`."""
    return [s.key for s in STAGES if artifact in s.produces]


def requires_scope(key: str) -> bool:
    """True if this stage sends packets to the client."""
    return _BY_KEY[key].active


# --------------------------------------------------------------------------- #
# Validation, the reorder guard
# --------------------------------------------------------------------------- #
def validate_plan(order, available=()) -> list[str]:
    """Check a proposed stage order; return [] if valid, else a list of problems."""
    if isinstance(available, str):
        available = [available]
    problems: list[str] = []
    seen: set[str] = set()
    produced: set[str] = set(available)
    for i, key in enumerate(order):
        pos = i + 1
        if key not in _BY_KEY:
            problems.append(f"unknown stage '{key}' (position {pos})")
            continue
        if key in seen:
            problems.append(f"duplicate stage '{key}' (position {pos})")
            continue
        seen.add(key)
        st = _BY_KEY[key]
        for req in st.requires:
            if req not in produced:
                problems.append(
                    f"stage '{key}' (position {pos}) requires '{req}', which no "
                    f"earlier stage in the plan produces and which is not listed "
                    f"as already available on disk")
        produced |= set(st.produces)
    return problems


def needs_inputs_union(order) -> list[str]:
    """Return the sorted union of inputs the selected stages need."""
    out: set[str] = set()
    for key in order:
        st = _BY_KEY.get(key)
        if st:
            out.update(st.needs_inputs)
    return sorted(out)


# --------------------------------------------------------------------------- #
# Drift guard, so the registry cannot silently fall out of sync with the code
# --------------------------------------------------------------------------- #
def consistency_problems() -> list[str]:
    """Cross-check the registry against the codebase; return [] when consistent."""
    problems: list[str] = []

    # 1. duplicate keys in the registry itself
    if len(_BY_KEY) != len(STAGES):
        problems.append("duplicate stage key(s) in STAGES")

    # 2. every tool the menu or preflight knows about has a registry Stage
    try:
        from . import vestibule as run_menu, vigil as preflight
        tool_keys = set(
            run_menu.PHASE0_TOOLS + run_menu.PHASE1_TOOLS + run_menu.PHASE2_TOOLS
            + preflight.PHASE1_TOOLS + preflight.PHASE2_TOOLS)
        for k in sorted(tool_keys):
            if k not in _BY_KEY:
                problems.append(
                    f"tool '{k}' is listed in run_menu/preflight but missing from "
                    f"the stage registry")
    except Exception as e:  # noqa: BLE001
        problems.append(f"could not cross-check menu/preflight lists: {e}")

    # 3. every required artifact has at least one producer in the registry
    all_produced: set[str] = set()
    for s in STAGES:
        all_produced |= set(s.produces)
    for s in STAGES:
        for req in s.requires:
            if req not in all_produced:
                problems.append(
                    f"stage '{s.key}' requires '{req}', which no stage in the "
                    f"registry produces (dangling edge)")

    # 4. the default order is itself a legal plan
    for p in validate_plan(DEFAULT_ORDER):
        problems.append(f"DEFAULT_ORDER is not a valid plan: {p}")

    # 5. every run_flag names a real field on a known config class
    flags = {s.run_flag for s in STAGES if s.run_flag}
    if flags:
        fields: set[str] = set()
        import dataclasses
        import importlib
        for mod, cls in (("canon", "Config"), ("recipe", "ReconConfig"),
                         ("apparatus", "ToolConfig")):
            try:
                c = getattr(importlib.import_module(f".{mod}", __package__), cls)
                fields |= {f.name for f in dataclasses.fields(c)}
            except Exception:  # noqa: BLE001
                continue
        if fields:
            for flag in sorted(flags):
                if flag not in fields:
                    problems.append(
                        f"run_flag '{flag}' is not a field on Config, ReconConfig "
                        f"or ToolConfig")

    return problems
