"""Tests for the origin pipeline pure cores."""
import json

import ipaddress

from prima_materia.origin_tool import (solve_crtsh_names, is_public_ipv4,
                                       solve_securitytrails_history,
                                       solve_virustotal_resolutions,
                                       solve_wayback_hosts, _in_any_cidr)


def test_parse_crtsh_names_splits_wildcards_and_filters_domain():
    payload = json.dumps([
        {"name_value": "*.example.com\norigin.example.com\nwww.example.com"},
        {"name_value": "mail.example.com", "common_name": "example.com"},
        {"name_value": "unrelated.other.net"},     # filtered out by domain
    ])
    names = solve_crtsh_names(payload, "example.com")
    assert "origin.example.com" in names
    assert "www.example.com" in names
    assert "example.com" in names                   # wildcard stripped to apex
    assert "mail.example.com" in names
    assert "unrelated.other.net" not in names
    assert names == sorted(names)                   # sorted + deduped


def test_parse_crtsh_names_bad_json():
    assert solve_crtsh_names("not json", "example.com") == []
    assert solve_crtsh_names("{}", "example.com") == []


def test_is_public_ipv4():
    assert is_public_ipv4("8.8.8.8") is True
    assert is_public_ipv4("10.0.0.1") is False
    assert is_public_ipv4("127.0.0.1") is False
    assert is_public_ipv4("not-an-ip") is False
    assert is_public_ipv4("::1") is False           # IPv6 excluded (v4 pipeline)


def test_parse_securitytrails_history_a():
    payload = json.dumps({"records": [
        {"first_seen": "2026-04-19", "last_seen": "2026-10-18",
         "values": [{"ip": "198.51.100.24"}]},
        {"first_seen": "2026-10-18", "last_seen": "2026-12-01",
         "values": [{"ip": "104.21.79.185"}]},
    ]})
    hist = solve_securitytrails_history(payload)
    assert ("198.51.100.24", "2026-04-19", "2026-10-18") in hist
    assert solve_securitytrails_history("not json") == []


def test_parse_virustotal_resolutions():
    payload = json.dumps({"data": [
        {"attributes": {"ip_address": "159.89.21.34"}},
        {"attributes": {"ip_address": "13.248.243.5"}},
    ]})
    assert solve_virustotal_resolutions(payload) == ["159.89.21.34", "13.248.243.5"]
    assert solve_virustotal_resolutions("{}") == []


def test_parse_wayback_hosts_scopes_to_domain():
    payload = json.dumps([
        ["original"],                                # CDX header row, dropped
        ["http://pay.full-lab.com/checkout"],
        ["https://www.full-lab.com/"],
        ["http://evil.com/x"],                       # off-domain, filtered
    ])
    hosts = solve_wayback_hosts(payload, "full-lab.com")
    assert hosts == ["pay.full-lab.com", "www.full-lab.com"]


def test_cloudflare_range_classifies_cdn_out():
    cf = [ipaddress.ip_network("104.21.0.0/16")]
    assert _in_any_cidr("104.21.79.185", cf) is True
    assert _in_any_cidr("198.51.100.24", cf) is False
    assert _in_any_cidr("not-an-ip", cf) is False
