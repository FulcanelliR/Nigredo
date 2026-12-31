"""Passive identity-provider detection for the credential-attack path.

Resolves which auth provider a domain uses WITHOUT any login attempt (no
password is ever sent, so there is no lockout risk), from two passive signals:

  1. MX records -> Microsoft 365 (``*.mail.protection.outlook.com``) vs Google
     Workspace (``aspmx.l.google.com`` / ``*.google.com``). Okta is an identity
     provider, not a mail host, so MX never points at it.
  2. Microsoft user-realm check
     (``https://login.microsoftonline.com/getuserrealm.srf``): an unauthenticated
     realm lookup that returns NameSpaceType = Managed (M365 / Entra, direct),
     Federated (M365 but federated to another IdP, and it NAMES the IdP, e.g.
     Okta), or Unknown (not on M365).

detect_provider returns a dict: {"provider": one of
"microsoft"/"google"/"okta"/"unknown", "via": signal, "detail": str}. The
caller maps that to PartyOn's ``--target`` and RAM's module. Microsoft and
Entra both present as "managed" and cannot be told apart passively, so M365 is
reported as "microsoft" (the default PartyOn target); the operator can override
to entra. Microsoft has been tightening these OSINT endpoints, so MX is used as
a fallback whenever the realm check gives no answer.
"""
from __future__ import annotations

_M365_MX = ("mail.protection.outlook.com", "mail.eo.outlook.com")
_GOOGLE_MX = ("aspmx.l.google.com", "googlemail.com", ".google.com", "smtp.google.com")
_REALM_URL = "https://login.microsoftonline.com/getuserrealm.srf"


def _mx_hosts(domain: str) -> list:
    """MX target hostnames for a domain, lowercased; [] on any failure."""
    try:
        import dns.resolver  # type: ignore
        ans = dns.resolver.resolve(domain, "MX", lifetime=8)
        return [str(r.exchange).rstrip(".").lower() for r in ans]
    except Exception:  # noqa: BLE001  (missing dep, NXDOMAIN, timeout, etc.)
        return []


def _userrealm(login: str, timeout: int = 10) -> dict:
    """Microsoft user-realm check (passive, no auth). {} on failure."""
    import re
    try:
        import requests
        r = requests.get(_REALM_URL, params={"login": login, "xml": "1"},
                         timeout=timeout)
        txt = r.text or ""
    except Exception:  # noqa: BLE001
        return {}
    out = {}
    for tag in ("NameSpaceType", "FederationBrandName", "AuthURL", "DomainName"):
        m = re.search(rf"<{tag}>(.*?)</{tag}>", txt, re.I | re.S)
        if m:
            out[tag] = m.group(1).strip()
    if not out:  # some responses are JSON (no xml=1 honored)
        try:
            j = r.json()
            for k in ("NameSpaceType", "FederationBrandName", "AuthURL", "DomainName"):
                if k in j:
                    out[k] = str(j[k])
        except Exception:  # noqa: BLE001
            pass
    return out


def detect_provider(domain: str, sample_email: "str | None" = None) -> dict:
    """Resolve the auth provider for a domain. Passive; never attempts a login."""
    domain = (domain or "").strip().lower().lstrip("@")
    login = (sample_email or f"user@{domain}").strip()

    mx = _mx_hosts(domain)
    mx_blob = " ".join(mx)
    is_m365_mx = any(s in mx_blob for s in _M365_MX)
    is_google_mx = any(s in mx_blob for s in _GOOGLE_MX)

    realm = _userrealm(login)
    ns = (realm.get("NameSpaceType") or "").lower()
    brand = realm.get("FederationBrandName") or ""

    if ns == "federated":
        if "okta" in brand.lower():
            return {"provider": "okta", "via": "realm",
                    "detail": f"M365 federated to {brand}"}
        # Federated to something else (Ping/ADFS/...). Name it, don't guess.
        return {"provider": "unknown", "via": "realm",
                "detail": f"M365 federated to {brand or 'an unrecognized IdP'}"}
    if ns == "managed":
        return {"provider": "microsoft", "via": "realm",
                "detail": "M365 managed (microsoft/entra; pick entra to override)"}

    # Realm check gave Unknown or no answer -> fall back to MX fingerprints.
    if is_m365_mx:
        return {"provider": "microsoft", "via": "mx", "detail": mx_blob}
    if is_google_mx:
        return {"provider": "google", "via": "mx", "detail": mx_blob}
    return {"provider": "unknown", "via": "none",
            "detail": mx_blob or "no MX or realm signal"}
