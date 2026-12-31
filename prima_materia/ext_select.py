"""Per-target file-extension selection for content discovery."""
from __future__ import annotations

from pathlib import Path
from urllib.parse import urlsplit

_STATIC = ["html", "txt"]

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
    """Return (host, host:port) lookup keys for a URL."""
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
    """Return the extension set for a 'webserver tech' blob, or [] if unsure."""
    hits = [exts for _name, signals, exts in _STACKS
            if any(s in blob for s in signals)]
    if len(hits) != 1:
        return []
    return _dedupe(hits[0] + _STATIC)

def coagula_index(outdir) -> dict[str, str]:
    """Build {host and host:port -> 'webserver tech' blob} from httpx output."""
    index: dict[str, str] = {}
    try:
        from .prospect import solve_httpx
        rows = solve_httpx(Path(outdir) / "httpx_output.jsonl")
    except Exception:  # noqa: BLE001
        rows = []
    for r in rows:
        blob = f"{r.get('webserver', '')} {r.get('tech', '')}".lower().strip()
        if not blob:
            continue
        host, hostport = _keys(r.get("url", ""))
        if hostport and hostport not in index:
            index[hostport] = blob
        if host:
            index[host] = (index.get(host, "") + " " + blob).strip()
    _merge_shodan(outdir, index)
    _merge_nmap(outdir, index)
    return index

def _merge_nmap(outdir, index: dict[str, str]) -> None:
    """Merge nmap service/version/CPE detection into the per-host tech index.

    Globs the engagement's nmap -oX output in priority order (deep -sV scan first,
    then alternate-flag stack sweeps, then the top-ports sweep as a fallback),
    folding each open port's service, product, version, and CPE strings into the
    blob, keyed by the host's IP and every hostname, exactly as the Shodan merge
    keys. Missing or unparseable files are skipped silently, so a run with no nmap
    XML leaves the index unchanged.
    """
    from pathlib import Path as _P
    base = _P(outdir)
    xml_files: list = []
    for pattern in ("phase2_deep_*.xml", "phase_stack_*.xml", "phase1_sweep.xml"):
        try:
            xml_files.extend(sorted(base.glob(pattern)))
        except OSError:
            continue
    if not xml_files:
        return
    try:
        from . import nmap_parser
    except Exception:  # noqa: BLE001
        return
    for xml in xml_files:
        try:
            hosts = nmap_parser.parse(xml)
        except Exception:  # noqa: BLE001
            continue
        for h in hosts:
            parts: list[str] = []
            for p in h.open_ports:
                for val in (p.service, p.product, p.version):
                    if val:
                        parts.append(str(val))
                for c in (p.cpe or []):
                    if c:
                        parts.append(str(c))
            blob = " ".join(parts).lower().strip()
            if not blob:
                continue
            keys = [str(getattr(h, "address", "") or "").lower()]
            keys += [str(hn).lower() for hn in (getattr(h, "hostnames", []) or [])]
            for k in keys:
                if k:
                    index[k] = (index.get(k, "") + " " + blob).strip()

def _merge_shodan(outdir, index: dict[str, str]) -> None:
    """Merge Shodan's cached tech from .shodan_cache.json into the index."""
    try:
        import json
        from pathlib import Path as _P
        cache = json.loads((_P(outdir) / ".shodan_cache.json").read_text())
        if not isinstance(cache, dict):
            return
    except (OSError, ValueError):
        return
    for rec in cache.values():
        if not isinstance(rec, dict):
            continue
        parts = (list(rec.get("cpes", []) or [])
                 + list(rec.get("products", []) or []))
        if rec.get("os"):
            parts.append(rec["os"])
        blob = " ".join(str(x) for x in parts).lower().strip()
        if not blob:
            continue
        keys = [str(rec.get("ip", "")).lower()]
        keys += [str(h).lower() for h in (rec.get("hostnames", []) or [])]
        for k in keys:
            if k:
                index[k] = (index.get(k, "") + " " + blob).strip()

def has_signal(url: str, index: dict[str, str]) -> bool:
    """True when we have any tech fingerprint for this host."""
    host, hostport = _keys(url)
    return bool(index.get(hostport) or index.get(host))

def select_extensions(url: str, index: dict[str, str], fallback_csv: str) -> str:
    """Return a comma-joined extension list for this target."""
    host, hostport = _keys(url)
    blob = index.get(hostport) or index.get(host)
    if not blob:
        return fallback_csv
    exts = _match(blob)
    if not exts:
        return fallback_csv
    return ",".join(exts)

_SECLISTS_WC = ("Discovery", "Web-Content")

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
    """Return the first (most specific) matching _PRODUCTS entry, or None."""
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
    """Resolve a Web-Content-relative candidate to an absolute SecLists path, or ''."""
    try:
        from .apparatus import find_seclists_base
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
    """Return the stack-specific SecLists wordlist path for this host, or `fallback`."""
    prod = _product_for(url, index)
    if not prod or not prod[2]:
        return fallback
    for cand in prod[2]:
        resolved = _resolve_seclists(cand)
        if resolved:
            return resolved
        try:
            from .wordlist_index import resolve_list
            a = resolve_list(cand)
            if a:
                return a
        except Exception:  # noqa: BLE001
            pass
    return fallback


def bq_paths_file(url: str, outdir) -> str:
    """Return outdir/bq_paths_<host>.txt for this url's host when present, else ''."""
    host, _ = _keys(url)
    if not host:
        return ""
    try:
        from .bigquery_wordlist import bq_paths_filename
        p = Path(outdir) / bq_paths_filename(host)
        return str(p) if p.is_file() else ""
    except Exception:  # noqa: BLE001
        return ""

def mined_paths_file(url: str, outdir) -> str:
    """Return outdir/crawl_paths_<host>.txt for this url's host when present, else ''.

    Mirrors bq_paths_file exactly, using the same host derivation and sanitization,
    so the crawl-mined observed-paths list resolves for the same hosts.
    """
    host, _ = _keys(url)
    if not host:
        return ""
    try:
        from .bigquery_wordlist import wordlist_filename
        p = Path(outdir) / wordlist_filename("crawl_paths", host)
        return str(p) if p.is_file() else ""
    except Exception:  # noqa: BLE001
        return ""

def params_file(url: str, outdir) -> str:
    """Return outdir/params_<host>.txt for this url's host when present, else ''."""
    host, _ = _keys(url)
    if not host:
        return ""
    try:
        from .bigquery_wordlist import wordlist_filename
        p = Path(outdir) / wordlist_filename("params", host)
        return str(p) if p.is_file() else ""
    except Exception:  # noqa: BLE001
        return ""

def highvalue_paths(url: str, index: dict[str, str]) -> tuple[str, list[str]]:
    """Return (product_name, [high-value paths]) for this host, or ("", [])."""
    prod = _product_for(url, index)
    if not prod or not prod[3]:
        return "", []
    return prod[0], list(prod[3])

def highvalue_file(url: str, index: dict[str, str], outdir) -> str:
    """Write this host's stack high-value paths to a file and return the path, or ''."""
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

# Stack-agnostic, high-signal paths run on every web host.
_UNIVERSAL_CRITICAL = [
    ".git/HEAD", ".git/config", ".git/", ".gitignore",
    ".svn/entries", ".svn/", ".hg/",
    ".env", ".env.bak", ".env.local", ".env.production", ".env.dev",
    ".DS_Store", ".htaccess", ".htpasswd",
    "robots.txt", "sitemap.xml", ".well-known/security.txt",
    "backup/", "backups/", "backup.zip", "backup.tar.gz", "backup.sql",
    "db.sql", "dump.sql", "database.sql", "www.zip", "site.zip",
    "admin/", "administrator/", "login", "config/", "config.bak", "config.old",
    ".aws/credentials", ".ssh/id_rsa", ".bash_history", ".npmrc", ".dockercfg",
    "server-status", "server-info", "status", "debug", "phpinfo.php",
    "actuator/health", "metrics",
]

def universal_critical_paths() -> list[str]:
    return _dedupe(_UNIVERSAL_CRITICAL)

def universal_critical_file(outdir) -> str:
    """Write the universal/critical list to a file and return the path, or ''."""
    try:
        p = Path(outdir) / "universal_critical.txt"
        if not p.is_file():
            p.write_text("\n".join(universal_critical_paths()) + "\n")
        return str(p)
    except OSError:
        return ""
