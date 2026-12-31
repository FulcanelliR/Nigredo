#!/usr/bin/env python3
"""Map Nessus findings to the validator tool for each."""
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
    """Return the validator tool for a finding, or 'manual' if none maps."""
    pid = (plugin_id or "").strip()
    if pid in PLUGIN_ID_MAP:
        return PLUGIN_ID_MAP[pid]
    name = (plugin_name or "").lower()
    for kw, tool in KEYWORD_MAP:
        if kw in name:
            return tool
    return "manual"

def solve_finding_line(finding: str) -> tuple[str, str]:
    """Extract (plugin_id, plugin_name) from a formatted finding line."""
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
    """Return {(proto, port): set(validators)} for a parsed Nessus host."""
    out: dict = {}
    for (proto, port), pd in nessus_host.get("ports", {}).items():
        tools = set()
        for f in pd.get("findings", []):
            pid, pname = solve_finding_line(f)
            v = validator_for(pid, pname)
            if v != "manual":
                tools.add(v)
        if tools:
            out[(proto, port)] = tools
    return out
