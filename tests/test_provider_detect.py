"""Passive provider detection maps MX + user-realm signals correctly.

Stubs the two network helpers (no DNS, no HTTP) and restores them after so the
rest of the suite is unaffected.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from prima_materia import augury as pd  # noqa: E402


def test_detect_provider_mapping():
    orig_mx, orig_realm = pd._mx_hosts, pd._userrealm
    try:
        # Managed M365 -> microsoft
        pd._mx_hosts = lambda d: ["acme-com.mail.protection.outlook.com"]
        pd._userrealm = lambda login, timeout=10: {"NameSpaceType": "Managed"}
        assert pd.detect_provider("acme.com")["provider"] == "microsoft"

        # Federated, brand names Okta -> okta
        pd._userrealm = lambda login, timeout=10: {
            "NameSpaceType": "Federated", "FederationBrandName": "Okta, Inc."}
        assert pd.detect_provider("acme.com")["provider"] == "okta"

        # Federated to an unrecognized IdP -> unknown (named, not guessed)
        pd._userrealm = lambda login, timeout=10: {
            "NameSpaceType": "Federated", "FederationBrandName": "PingFederate"}
        assert pd.detect_provider("acme.com")["provider"] == "unknown"

        # Realm unknown, Google MX -> google
        pd._mx_hosts = lambda d: ["aspmx.l.google.com", "alt1.aspmx.l.google.com"]
        pd._userrealm = lambda login, timeout=10: {"NameSpaceType": "Unknown"}
        assert pd.detect_provider("acme.com")["provider"] == "google"

        # No signal at all -> unknown
        pd._mx_hosts = lambda d: []
        pd._userrealm = lambda login, timeout=10: {}
        assert pd.detect_provider("acme.com")["provider"] == "unknown"
    finally:
        pd._mx_hosts, pd._userrealm = orig_mx, orig_realm


if __name__ == "__main__":
    test_detect_provider_mapping()
    print("ok: provider detection mapping")
