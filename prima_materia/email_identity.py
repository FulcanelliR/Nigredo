# nigredo, a two-engine recon and active-scan orchestrator for authorized
# penetration testing.
# Copyright (C) 2026 Fulcanelli Rosetta
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, either version 3 of the License, or (at your option) any
# later version. It is distributed WITHOUT ANY WARRANTY; see the GNU AGPL for
# details <https://www.gnu.org/licenses/>.
"""Identify an org's mail and identity providers and grade email spoofability."""
from __future__ import annotations

import json
import re
import socket
from pathlib import Path
from typing import Dict, List, Optional
from urllib.parse import urlparse

# Mail / filtering provider identification.
# token -> provider label.
_MAIL_TOKENS: List[tuple[str, str]] = [
    ("mail.protection.outlook.com", "Microsoft 365 (Exchange Online)"),
    ("spf.protection.outlook.com", "Microsoft 365 (Exchange Online)"),
    ("outlook.com", "Microsoft 365 (Exchange Online)"),
    ("aspmx.l.google.com", "Google Workspace"),
    ("googlemail.com", "Google Workspace"),
    ("_spf.google.com", "Google Workspace"),
    ("pphosted.com", "Proofpoint"),
    ("ppe-hosted.com", "Proofpoint"),
    ("proofpoint.com", "Proofpoint"),
    ("mimecast.com", "Mimecast"),
    ("mimecast.co.za", "Mimecast"),
    ("messagelabs.com", "Broadcom/Symantec Email Security (MessageLabs)"),
    ("messagelabs.net", "Broadcom/Symantec Email Security (MessageLabs)"),
    ("secureserver.net", "GoDaddy"),
    ("zoho.com", "Zoho Mail"),
    ("zoho.eu", "Zoho Mail"),
    ("amazonses.com", "Amazon SES"),
    ("mandrillapp.com", "Mailchimp (Mandrill)"),
    ("servers.mcsv.net", "Mailchimp"),
    ("sendgrid.net", "SendGrid"),
    ("mailgun.org", "Mailgun"),
    ("sparkpostmail.com", "SparkPost"),
    ("mx.cloudflare.net", "Cloudflare Email Routing"),
    ("messagingengine.com", "Fastmail"),
    ("barracudanetworks.com", "Barracuda"),
    ("trendmicro.com", "Trend Micro"),
    ("cisco.com", "Cisco Secure Email (IronPort)"),
    ("iphmx.com", "Cisco Secure Email (IronPort)"),
    ("protonmail", "Proton Mail"),
    ("qq.com", "Tencent QQ Mail"),
    ("yandex", "Yandex"),
]


def identify_mail_provider(mx_hosts: List[str], spf_includes: List[str],
                           dkim_hosts: List[str], dmarc_rua_hosts: List[str]) -> Dict:
    """Map DNS evidence to a mail/filtering provider."""
    def _match(values: List[str]) -> List[tuple[str, str]]:
        hits = []
        for v in values:
            vl = (v or "").lower()
            for token, label in _MAIL_TOKENS:
                if token in vl:
                    hits.append((label, v))
        return hits

    mx_hits = _match(mx_hosts)
    spf_hits = _match(spf_includes)
    all_hits = mx_hits + spf_hits + _match(dkim_hosts) + _match(dmarc_rua_hosts)

    primary = mx_hits[0][0] if mx_hits else (spf_hits[0][0] if spf_hits else "unknown")
    spf_backend = ""
    for label, _ in spf_hits:
        if label != primary:
            spf_backend = label
            break
    corroborated = bool(mx_hits and any(l == primary for l, _ in spf_hits))
    return {
        "primary": primary,
        "spf_backend": spf_backend,
        "corroborated": corroborated,
        "evidence": {
            "mx": mx_hosts,
            "spf_includes": spf_includes,
            "matches": sorted({l for l, _ in all_hits}),
        },
    }


# Email spoofability scorecard.
def _spf_qualifier(spf_record: str) -> str:
    """Return the SPF 'all' mechanism qualifier, or '' when absent."""
    if not spf_record:
        return ""
    m = re.search(r"([-~?+])all\b", spf_record.lower())
    return m.group(1) if m else ""


def _dmarc_policy(dmarc_record: str) -> str:
    """The DMARC p= policy: reject | quarantine | none | '' when absent."""
    if not dmarc_record:
        return ""
    m = re.search(r"\bp\s*=\s*(reject|quarantine|none)", dmarc_record.lower())
    return m.group(1) if m else ""


def spoofability_scorecard(spf_record: str, spf_count: int, dmarc_record: str,
                           has_dkim: bool) -> Dict:
    """Grade A-F for how hard it is to spoof mail from this domain."""
    reasons: List[str] = []
    score = 0
    spf_all = _spf_qualifier(spf_record)
    policy = _dmarc_policy(dmarc_record)

    # SPF contribution.
    if not spf_record:
        reasons.append("no SPF record (sending IPs unrestricted)")
    elif spf_count > 1:
        reasons.append("multiple SPF records (PermError; SPF effectively void)")
    elif spf_all == "-":
        score += 30; reasons.append("SPF -all (hardfail)")
    elif spf_all == "~":
        score += 20; reasons.append("SPF ~all (softfail; weaker)")
    elif spf_all in ("?", ""):
        score += 5; reasons.append("SPF neutral/no explicit all (no protection)")
    elif spf_all == "+":
        reasons.append("SPF +all (passes everyone; worthless)")

    # DMARC contribution.
    if not dmarc_record:
        reasons.append("no DMARC record (From: header not protected)")
    elif policy == "reject":
        score += 55; reasons.append("DMARC p=reject (enforced)")
    elif policy == "quarantine":
        score += 40; reasons.append("DMARC p=quarantine (enforced to spam)")
    elif policy == "none":
        score += 10; reasons.append("DMARC p=none (monitoring only, NOT enforced)")
    else:
        reasons.append("DMARC present but no valid p= (not enforced)")

    # DKIM contribution.
    if has_dkim:
        score += 15; reasons.append("DKIM key published")
    else:
        reasons.append("no DKIM key found")

    # Grade.
    if policy not in ("reject", "quarantine"):
        score = min(score, 45)
        if "capped: DMARC not enforced -> From: still spoofable" not in reasons:
            reasons.append("capped at D: DMARC not enforced, From: still spoofable")

    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 45:
        grade = "D"
    elif score >= 25:
        grade = "E"
    else:
        grade = "F"
    return {"grade": grade, "score": score, "policy": policy or "none/absent",
            "spf_all": spf_all or "absent", "reasons": reasons}


# Identity-provider fingerprint.
_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
_HTTP_TIMEOUT = 6.0


def _http_get(url: str, timeout: float = _HTTP_TIMEOUT):
    """GET a URL and return (status, text), or (None, '') on transport failure."""
    import urllib.error
    import urllib.request
    req = urllib.request.Request(url, headers={"User-Agent": _UA,
                                               "Accept": "application/json, */*"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read(262144).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        try:
            body = e.read(262144).decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            body = ""
        return e.code, body
    except Exception:  # noqa: BLE001
        return None, ""


def _idp_from_url(url: str) -> str:
    """Classify an external IdP from a federation URL's host."""
    host = (urlparse(url).hostname or url).lower()
    if "adfs" in url.lower() or host.startswith("sts.") or "/adfs/" in url.lower():
        return "ADFS / on-prem STS (%s)" % host
    if "okta" in host:
        return "Okta (%s)" % host
    if "ping" in host or "pingone" in host or "pingidentity" in host:
        return "Ping (%s)" % host
    if "duosecurity" in host or host.startswith("duo."):
        return "Duo (%s)" % host
    if "onelogin" in host:
        return "OneLogin (%s)" % host
    return host or "unknown"


def fingerprint_identity(domain: str) -> Dict:
    """Name the identity provider and tenant from public endpoints."""
    out: Dict = {"m365": False, "namespace_type": "", "identity_provider": "",
                 "tenant_guid": "", "cloud_instance": "", "generic_oidc_issuer": "",
                 "notes": []}

    # getuserrealm.
    status, body = _http_get(
        "https://login.microsoftonline.com/common/userrealm/user@%s?api-version=1.0" % domain)
    realm = {}
    if status and body:
        try:
            realm = json.loads(body)
        except Exception:  # noqa: BLE001
            realm = {}
    acct = (realm.get("account_type") or "").strip()
    out["namespace_type"] = acct
    out["cloud_instance"] = realm.get("cloud_instance_name", "") or ""
    if acct == "Managed":
        out["m365"] = True
        out["identity_provider"] = "Microsoft Entra ID (cloud, managed)"
    elif acct == "Federated":
        out["m365"] = True
        fed_url = (realm.get("federation_active_auth_url")
                   or realm.get("federation_metadata_url") or "")
        out["identity_provider"] = ("Federated -> %s" % _idp_from_url(fed_url)) if fed_url \
            else "Federated (external IdP, URL not disclosed)"
    elif acct:
        out["notes"].append("getuserrealm account_type=%s (not an M365 domain)" % acct)

    # OpenID configuration -> tenant GUID.
    if out["m365"]:
        st2, b2 = _http_get(
            "https://login.microsoftonline.com/%s/v2.0/.well-known/openid-configuration" % domain)
        if st2 == 200 and b2:
            m = re.search(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                          r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", b2)
            if m:
                out["tenant_guid"] = m.group(0)
        elif st2 == 400 and "AADSTS90002" in (b2 or ""):
            out["notes"].append("openid-config: AADSTS90002 (tenant not found)")
    else:
        # Non-M365: probe the org's own OIDC discovery document.
        st3, b3 = _http_get("https://%s/.well-known/openid-configuration" % domain)
        if st3 == 200 and b3:
            try:
                issuer = json.loads(b3).get("issuer", "")
            except Exception:  # noqa: BLE001
                issuer = ""
            if issuer:
                out["generic_oidc_issuer"] = issuer
                if not out["identity_provider"]:
                    out["identity_provider"] = "self-hosted OIDC (issuer %s)" % issuer
    if not out["identity_provider"]:
        out["identity_provider"] = "unknown (no M365 realm, no public OIDC)"
    return out


# DNS gathering + orchestration.
def _mx_hosts(domain: str, lifetime: float = 3.0) -> List[str]:
    try:
        from .record_audit import _resolver
        ans = _resolver(lifetime).resolve(domain, "MX")
        hosts = []
        for r in ans:
            h = str(getattr(r, "exchange", r)).rstrip(".")
            if h:
                hosts.append(h)
        return hosts
    except Exception:  # noqa: BLE001
        return []


def _spf_includes(spf_record: str) -> List[str]:
    """Return include: and redirect= hosts from an SPF record."""
    out = []
    for m in re.finditer(r"(?:include:|redirect=)([^\s]+)", spf_record or "", re.I):
        out.append(m.group(1).strip())
    return out


def _dmarc_rua_hosts(dmarc_record: str) -> List[str]:
    out = []
    for m in re.finditer(r"mailto:[^@\s;,]+@([^\s;,]+)", dmarc_record or "", re.I):
        out.append(m.group(1).strip())
    return out


def run_email_identity(domain: str, outdir, *, dkim_records=None,
                       lifetime: float = 3.0, do_identity: bool = True) -> Dict:
    """Gather provider, spoofability, and identity for one domain and write a JSON sidecar."""
    outdir = Path(outdir)
    try:
        from .record_audit import _txt
        spf_records = [t for t in (_txt(domain, lifetime) or [])
                       if t.lower().startswith("v=spf1")]
        dmarc = [t for t in (_txt("_dmarc.%s" % domain, lifetime) or [])
                 if t.lower().startswith("v=dmarc1")]
    except Exception:  # noqa: BLE001
        spf_records, dmarc = [], []
    spf = spf_records[0] if spf_records else ""
    dmarc_rec = dmarc[0] if dmarc else ""
    mx = _mx_hosts(domain, lifetime)

    provider = identify_mail_provider(mx, _spf_includes(spf), [], _dmarc_rua_hosts(dmarc_rec))
    score = spoofability_scorecard(spf, len(spf_records), dmarc_rec, bool(dkim_records))
    identity = fingerprint_identity(domain) if do_identity else {}

    result = {
        "domain": domain,
        "mail_provider": provider,
        "spoofability": score,
        "identity": identity,
    }
    safe = domain.replace("/", "_")
    try:
        (outdir / ("record_audit_identity_%s.json" % safe)).write_text(
            json.dumps(result, indent=2), encoding="utf-8")
    except OSError:
        pass
    return result
