"""Sensitive-file pattern library."""
from __future__ import annotations

SENSITIVE_CATEGORIES = {
    "credentials": ["credential", "creds", "password", "passwd", ".htpasswd",
                    "secret", "token", ".aws/credentials", "id_rsa", "id_dsa",
                    "authorized_keys", ".ssh"],
    "keys_certs": [".pem", ".ppk", ".key", ".pfx", ".p12", ".kdbx", ".keystore",
                   ".jks", "privatekey", "private_key", ".asc", ".gpg"],
    "env_config": [".env", "env.", ".envrc", "config", "conf", "settings",
                   "web.config", "wp-config", "application.properties",
                   ".npmrc", ".dockercfg", ".docker/config", "appsettings"],
    "database": ["backup", ".bak", "dump", ".sql", "database", ".db",
                 ".sqlite", ".mdb", ".dbf", "mysqldump", "pg_dump"],
    "vcs": [".git/config", ".git-credentials", ".svn", ".gitignore-like"],
    "archives": [".zip", ".tar", ".gz", ".7z", ".rar", ".tgz", "export",
                 "archive"],
    "cloud": ["aws", "azure", "gcp", "terraform", ".tfstate", ".tfvars",
              "serviceaccount", "service-account"],
    "business": ["confidential", "internal", "payroll", "invoice", "ssn",
                 "salary", "financial", "contract", "nda"],
}

SENSITIVE_HINTS = sorted({h for hints in SENSITIVE_CATEGORIES.values() for h in hints})

SENSITIVE_REGEXES = [
    r".*\.(env|envrc)$",
    r".*\.(pem|ppk|key|pfx|p12|kdbx|keystore|jks)$",
    r".*(id_rsa|id_dsa|authorized_keys).*",
    r".*\.(sql|bak|dump|sqlite|db|mdb|dbf)$",
    r".*(wp-config|web\.config|appsettings|application\.properties).*",
    r".*(\.git/config|\.git-credentials|\.aws/credentials|\.htpasswd).*",
    r".*\.(tfstate|tfvars)$",
    r".*(credential|password|secret|token).*",
]

def categorize(filename: str, fullpath: str = "") -> str:
    """Return the sensitive category a file matches (or '' if none)."""
    hay = (filename + " " + fullpath).lower()
    for cat in ("credentials", "keys_certs", "env_config", "database", "vcs",
                "cloud", "business", "archives"):
        for hint in SENSITIVE_CATEGORIES[cat]:
            if hint in hay:
                return cat
    return ""

def is_sensitive(filename: str, fullpath: str = "") -> str:
    """Return 'Y' if the file matches any sensitive indicator, else ''."""
    return "Y" if categorize(filename, fullpath) else ""
