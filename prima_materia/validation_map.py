#!/usr/bin/env python3
"""Map Nessus findings to the Nigredo tool that independently validates them.

This is the routing layer of the two-tool validation philosophy applied to
FINDINGS (not just discovery): when Nessus reports something, the corresponding
validator is forced to run against that host:port so a second, independent tool
confirms (or contradicts) it.

Matching is two-tier for accuracy:
  1. plugin ID , exact match against known Nessus plugin IDs (most precise)
  2. keyword   , fallback on the plugin name for anything not in the ID table

Phase 1 (this module): routing + forcing the validator + capturing failures.
Phase 2 (later): parse each validator's actual output and cross-reference it
against the Nessus finding to produce a "Validated Results: Yes/No/, " verdict.
That needs real tool output to build reliably, so it's intentionally deferred.

Validators: testssl (TLS/SSL), ssh-audit (SSH), nuclei (web/other). "manual"
means no automated validator maps to this finding, a human should check it.
"""
from __future__ import annotations

PLUGIN_ID_MAP = {
    "42873": "testssl",
    "94437": "testssl",
    "157288": "testssl",
    "104743": "testssl",
    "20007": "testssl",
    "78479": "testssl",
    "83875": "testssl",
    "83738": "testssl",
    "81606": "testssl",
    "58751": "testssl",
    "65821": "testssl",
    "142960": "testssl",
    "51192": "testssl",
    "45411": "testssl",
    "15901": "testssl",
    "10863": "testssl",
    "21643": "testssl",
    "62565": "testssl",
    "153953": "ssh-audit",
    "153588": "ssh-audit",
    "70658": "ssh-audit",
    "90317": "ssh-audit",
    "10881": "ssh-audit",
    "10267": "ssh-audit",
}

KEYWORD_MAP = [
    ("sweet32", "testssl"),
    ("poodle", "testssl"),
    ("beast", "testssl"),
    ("drown", "testssl"),
    ("freak", "testssl"),
    ("logjam", "testssl"),
    ("bar mitzvah", "testssl"),
    ("barmitzvah", "testssl"),
    ("crime", "testssl"),
    ("heartbleed", "testssl"),
    ("robot attack", "testssl"),
    ("rc4", "testssl"),
    ("cipher", "testssl"),
    ("hsts", "testssl"),
    ("strict-transport", "testssl"),
    ("certificate", "testssl"),
    ("ssl", "testssl"),
    ("tls", "testssl"),
    ("ssh weak", "ssh-audit"),
    ("ssh server cbc", "ssh-audit"),
    ("ssh ", "ssh-audit"),
    ("http header", "nuclei"),
    ("http methods", "nuclei"),
    ("http trace", "nuclei"),
    ("web server", "nuclei"),
    ("clickjack", "nuclei"),
    ("x-frame", "nuclei"),
    ("cors", "nuclei"),
]

def validator_for(plugin_id: str, plugin_name: str) -> str:
    """Return the validator tool for a finding, or 'manual' if none maps.

    plugin_id is checked first (exact, precise); plugin_name keyword second.
    """
    pid = (plugin_id or "").strip()
    if pid in PLUGIN_ID_MAP:
        return PLUGIN_ID_MAP[pid]
    name = (plugin_name or "").lower()
    for kw, tool in KEYWORD_MAP:
        if kw in name:
            return tool
    return "manual"

def parse_finding_line(finding: str) -> tuple[str, str]:
    """From a formatted finding line
    '[TCP 443] -Medium- 142960 HSTS Missing From HTTPS Server'
    extract (plugin_id, plugin_name) for routing. Returns ('','') if unparsable.
    """
    try:
        after = finding.split("- ", 1)[-1]
        parts = after.split(" ", 1)
        pid = parts[0].strip()
        name = parts[1].strip() if len(parts) > 1 else ""
        if pid.isdigit():
            return pid, name
    except (IndexError, ValueError):
        pass
    return "", finding

def validators_for_host(nessus_host: dict) -> dict:
    """Given a parsed Nessus host, return {(proto, port): set(validators)} for
    every port that has at least one validatable finding. Used to FORCE those
    validators to run on those host:ports."""
    out: dict = {}
    for (proto, port), pd in nessus_host.get("ports", {}).items():
        tools = set()
        for f in pd.get("findings", []):
            pid, pname = parse_finding_line(f)
            v = validator_for(pid, pname)
            if v != "manual":
                tools.add(v)
        if tools:
            out[(proto, port)] = tools
    return out
