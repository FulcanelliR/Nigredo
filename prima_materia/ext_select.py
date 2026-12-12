"""Per-target file-extension selection for content discovery (ffuf, feroxbuster).

THE PROBLEM THIS SOLVES
-----------------------
Both tools were handed one global extension list (php,html,txt,asp,aspx,jsp,json)
and fired it at every host. Each extension is a full extra sweep of the wordlist,
so a 7-extension list sends roughly 7x the requests of a bare one. On an IIS host
the php/jsp/json sweeps are guaranteed misses; on a PHP host the asp/aspx/jsp
sweeps are guaranteed misses. That is the flooding / over-querying we want gone.

THE FIX
-------
httpx already fingerprints each live URL (its 'webserver' header and detected
'tech') into httpx_output.jsonl. We read that and hand each target only the
extensions that match its stack.

SAFETY RULE — NEVER UNDER-COVER
-------------------------------
We trim ONLY when we positively recognize a platform/language for that exact
host. If the host was never fingerprinted, or the signals are ambiguous (two
stacks at once), we return the caller's configured list unchanged — i.e. exactly
today's behavior. Trimming is a confident optimization, never a guess that could
drop a real finding.

This is intentionally conservative: a bare "nginx" or "Apache" with no language
signal still gets the full list, because nginx/Apache alone does not tell us the
backend. A future, more aggressive mode can be layered on; this one only trims
what it is sure about.
"""
from __future__ import annotations

from pathlib import Path
from urllib.parse import urlsplit

# Statics worth requesting on any known stack.
_STATIC = ["html", "txt"]

# Each entry: (name, [signal substrings matched against 'webserver tech',
# lowercased], [extensions WITHOUT a leading dot]).
#
# Signals are chosen to be specific. Note the deliberate ABSENCE of a bare
# "java" signal: httpx reports "JavaScript" on almost every site, and "java"
# is a substring of "javascript" — matching it would misfire the Java set
# everywhere. We match concrete Java servers/frameworks instead.
_STACKS: list[tuple[str, list[str], list[str]]] = [
    ("iis",
     ["microsoft-iis", "iis/", "asp.net", "aspnet", "x-aspnet"],
     ["asp", "aspx", "ashx", "asmx", "config"]),
    ("coldfusion",
     ["coldfusion", "cfml", "lucee"],
     ["cfm", "cfc"]),
    ("java",
     ["tomcat", "jboss", "wildfly", "jetty", "glassfish", "weblogic",
      "websphere", "spring", "servlet", "jsf", "struts", "grails"],
     ["jsp", "jspx", "do", "action"]),
    ("php",
     ["php", "wordpress", "drupal", "joomla", "laravel", "symfony",
      "codeigniter", "magento", "typo3", "prestashop", "moodle"],
     ["php", "phtml", "php5", "inc"]),
]


def _keys(url: str) -> tuple[str, str]:
    """Return (host, host:port) lookup keys for a URL. Port is resolved from the
    scheme when absent, matching how httpx records its rows."""
    try:
        p = urlsplit(url if "://" in url else "http://" + url)
    except ValueError:
        return "", ""
    host = (p.hostname or "").lower()
    if not host:
        return "", ""
    try:
        port = p.port
    except ValueError:
        port = None
    if not port:
        port = 443 if p.scheme == "https" else 80
    return host, f"{host}:{port}"


def _dedupe(items: list[str]) -> list[str]:
    return list(dict.fromkeys(e for e in items if e))


def _match(blob: str) -> list[str]:
    """Return the extension set for a 'webserver tech' blob, or [] when we are
    not confident: [] means no stack matched, OR more than one matched
    (ambiguous). The caller falls back to its configured list in both cases."""
    hits = [exts for _name, signals, exts in _STACKS
            if any(s in blob for s in signals)]
    if len(hits) != 1:
        return []
    return _dedupe(hits[0] + _STATIC)


def build_index(outdir) -> dict[str, str]:
    """Build {host and host:port -> 'webserver tech' blob} from httpx_output.jsonl.

    Returns {} if the file is missing (httpx has not run yet) — callers then get
    their configured list, so a missing fingerprint is never worse than today.

    Per-port keys are kept separate; the host-only key merges all ports' blobs.
    select_extensions tries the exact host:port first, so a host that runs IIS on
    :443 and Tomcat on :8080 is trimmed correctly per port, and only the
    host-only fallback (used when ports don't line up) sees the merged, and
    therefore ambiguous (= no-trim), blob.
    """
    index: dict[str, str] = {}
    try:
        from .web_discovery import parse_httpx
        rows = parse_httpx(Path(outdir) / "httpx_output.jsonl")
    except Exception:  # noqa: BLE001
        return index
    for r in rows:
        blob = f"{r.get('webserver', '')} {r.get('tech', '')}".lower().strip()
        if not blob:
            continue
        host, hostport = _keys(r.get("url", ""))
        if hostport and hostport not in index:
            index[hostport] = blob          # exact port: first row wins, kept clean
        if host:
            index[host] = (index.get(host, "") + " " + blob).strip()
    return index


def select_extensions(url: str, index: dict[str, str], fallback_csv: str) -> str:
    """Return a comma-joined extension list (no dots) for this target.

    Trims to the host's detected stack only when confident; otherwise returns
    fallback_csv unchanged. Pure function of its inputs — easy to test."""
    host, hostport = _keys(url)
    blob = index.get(hostport) or index.get(host)
    if not blob:
        return fallback_csv                 # not fingerprinted -> behave as today
    exts = _match(blob)
    if not exts:
        return fallback_csv                 # ambiguous / unknown stack -> as today
    return ",".join(exts)


# ---------------------------------------------------------------------------
# Tech-aware WORDLIST selection + high-value path bundle.
#
# Extensions (above) cut wasted sweeps; the wordlist is the other half. On a
# POSITIVELY identified product we swap the generic raft list for the list that
# was MADE for that stack, and we always check a tiny bundle of that stack's
# crown-jewel paths. When we cannot identify the product, the caller keeps its
# configured (raft-medium) list, so an unknown host is never under-covered.
#
# Detection here is ORDERED and specific-first (most specific product wins),
# unlike the coarse extension matcher above. Wordlist names are the CURRENT
# SecLists paths (verified against the official repo on 2026-12-11); older flat
# names are listed as fallbacks, and '*' entries are globbed, because SecLists
# 2025.1 reorganized these into subfolders. Every path is resolved against the
# ACTUAL install and falls back to raft when absent — the page's own advice
# ("confirm paths against the installed tree").
#
# High-value paths come from the operator's own Part-13 fingerprint table.
# They are stored WITHOUT a leading slash so they work as FUZZ words.
_SECLISTS_WC = ("Discovery", "Web-Content")

# (name, [signals], [wordlist candidates rel to Web-Content | [] = keep raft],
#  [high-value paths])
_PRODUCTS: list[tuple[str, list[str], list[str], list[str]]] = [
    ("wordpress", ["wordpress", "wp-"], ["CMS/wordpress.fuzz.txt"],
     ["wp-login.php", "wp-admin/", "wp-json/wp/v2/users", "xmlrpc.php",
      "wp-content/", "wp-config.php.bak"]),
    ("drupal", ["drupal"], ["CMS/Drupal.txt"],
     ["user/login", "CHANGELOG.txt", "core/CHANGELOG.txt",
      "sites/default/files/"]),
    ("joomla", ["joomla"], ["CMS/joomla-plugins.fuzz.txt", "CMS/joomla*.txt"],
     ["administrator/", "api/index.php", "configuration.php.bak",
      "language/en-GB/en-GB.xml", "components/"]),
    ("moodle", ["moodle"], ["CMS/moodle*.txt"], []),
    ("magento", ["magento"], [],
     ["magento_version", "app/etc/env.php", "downloader/", "rest/V1/"]),
    ("sharepoint", ["sharepoint"], ["CMS/Sharepoint.txt", "SharePoint.txt"],
     ["_vti_pvt/service.cnf", "_layouts/", "_vti_bin/"]),
    ("phpmyadmin", ["phpmyadmin"], [],
     ["phpmyadmin/", "pma/", "setup/", "phpmyadmin/setup/"]),
    ("jenkins", ["jenkins", "hudson"],
     ["Service-Specific/Jenkins-Hudson.txt", "Jenkins-Hudson.txt"],
     ["script", "scriptText", "asynchPeople/", "api/json", "credentials/",
      "whoAmI/"]),
    ("gitlab", ["gitlab"], [],
     ["users/sign_in", "explore", "api/v4/projects", "-/metrics", "help"]),
    ("grafana", ["grafana"], [],
     ["login", "api/health", "api/datasources", "metrics"]),
    ("kibana", ["kibana"], [],
     ["app/kibana", "api/status", "api/console/proxy", "app/dev_tools"]),
    ("elasticsearch", ["elasticsearch"], [],
     ["_cat/indices", "_cluster/health", "_search", "_nodes", "_cat/health"]),
    ("laravel", ["laravel"], [],
     ["telescope", "horizon", "_ignition/execute-solution", ".env",
      "storage/logs/laravel.log", "_debugbar"]),
    ("django", ["django"], [],
     ["admin/", "__debug__/", "static/admin/", "media/"]),
    ("flask", ["flask", "werkzeug"], [],
     ["console", "static/", "debug"]),
    ("rails", ["ruby on rails", "phusion", "mod_rails"], [],
     ["rails/info/routes", "rails/info/properties", "config/database.yml",
      "assets/"]),
    ("spring", ["spring"],
     ["Programming-Language-Specific/Java-Spring-Boot.txt", "spring-boot.txt"],
     ["actuator/env", "actuator/heapdump", "actuator/mappings",
      "actuator/beans", "actuator/jolokia", "actuator/health"]),
    ("express", ["express"], [],
     ["package.json", ".env", "debug", "status"]),
    ("iis", ["microsoft-iis", "iis/", "asp.net", "aspnet", "x-aspnet"],
     ["Web-Servers/IIS.txt", "IIS.fuzz.txt", "IIS.txt"],
     ["trace.axd", "elmah.axd", "web.config", "web.config.bak",
      "web.config.old", "connectionstrings.config", "WebResource.axd",
      "aspnet_client/", "_vti_pvt/service.cnf"]),
    ("tomcat", ["tomcat", "coyote"],
     ["Web-Servers/Apache-Tomcat.txt", "tomcat.txt"],
     ["manager/html", "host-manager/html", "manager/status", "examples/",
      "docs/"]),
    ("apache", ["apache"], ["Web-Servers/Apache.txt", "Apache.fuzz.txt"],
     ["server-status", "server-info", ".htaccess", ".htpasswd", "cgi-bin/"]),
    ("nginx", ["nginx"], [],
     ["nginx_status", "basic_status", "status", ".well-known/"]),
]


def _detect_product(blob: str):
    """Return the first (most specific) matching _PRODUCTS entry, or None.

    Ordered, specific-first: a WordPress-on-Apache host resolves to 'wordpress',
    not 'apache', because wordpress is listed earlier. No ambiguity fallback here
    (unlike extensions) — specificity order is the tie-break."""
    for entry in _PRODUCTS:
        if any(s in blob for s in entry[1]):
            return entry
    return None


def _product_for(url: str, index: dict[str, str]):
    host, hostport = _keys(url)
    blob = index.get(hostport) or index.get(host)
    if not blob:
        return None
    return _detect_product(blob)


def _resolve_seclists(cand: str) -> str:
    """Resolve a Web-Content-relative candidate (possibly a glob) to an absolute
    path on the installed SecLists tree, or "" if not present."""
    try:
        from .tools import find_seclists_base
        base = find_seclists_base()
    except Exception:  # noqa: BLE001
        base = None
    if not base:
        return ""
    wc = Path(base).joinpath(*_SECLISTS_WC)
    if "*" in cand:
        parent = wc / Path(cand).parent
        pattern = Path(cand).name
        try:
            matches = sorted(parent.glob(pattern))
        except OSError:
            matches = []
        return str(matches[0]) if matches else ""
    p = wc / cand
    return str(p) if p.is_file() else ""


def select_wordlist(url: str, index: dict[str, str], fallback: str = "") -> str:
    """Return the stack-specific SecLists wordlist path for this host, or
    `fallback` (the caller's configured raft list) when the product is unknown,
    has no dedicated list, or the list is not installed.

    'Targeted replaces generic': a positive product match with an on-disk list
    returns THAT list in place of raft. Everything else returns `fallback`."""
    prod = _product_for(url, index)
    if not prod or not prod[2]:
        return fallback                     # unknown, or framework with no list
    for cand in prod[2]:
        resolved = _resolve_seclists(cand)
        if resolved:
            return resolved
    return fallback                         # named list not on disk -> raft


def highvalue_paths(url: str, index: dict[str, str]) -> tuple[str, list[str]]:
    """Return (product_name, [high-value paths]) for this host, or ("", [])."""
    prod = _product_for(url, index)
    if not prod or not prod[3]:
        return "", []
    return prod[0], list(prod[3])


def highvalue_file(url: str, index: dict[str, str], outdir) -> str:
    """Write this host's stack high-value paths to outdir/highvalue_<stack>.txt
    (idempotent) and return the path, or "" when the stack has none. These are
    ~5-10 near-guaranteed-signal paths per stack, at negligible request cost."""
    name, paths = highvalue_paths(url, index)
    if not paths:
        return ""
    try:
        p = Path(outdir) / f"highvalue_{name}.txt"
        if not p.is_file():
            p.write_text("\n".join(paths) + "\n")
        return str(p)
    except OSError:
        return ""
