"""Web probe: confirm HTTP(S) protocol and curl each web endpoint."""
from __future__ import annotations

from urllib.parse import urlsplit, urlunsplit

import http.client
import socket
import ssl
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

@dataclass
class ProbeResult:
    host: str
    port: int
    scheme: str = ""
    url: str = ""
    status: int | None = None
    server: str = ""
    title: str = ""
    error: str = ""
    is_redirect: bool = False
    redirect_location: str = ""
    same_host_redirect: bool = False

def _try_scheme(host: str, port: int, scheme: str, timeout: float) -> int | None:
    """Return an HTTP status code if the port answers HTTP(S), else None."""
    try:
        if scheme == "https":
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
        conn.request("HEAD", "/")
        resp = conn.getresponse()
        conn.close()
        return resp.status
    except (ssl.SSLError, http.client.HTTPException, socket.error, OSError):
        return None

def confirm_protocol(host: str, port: int, timeout: float = 6.0) -> str:
    """Return 'https', 'http', or '' based on what the port actually speaks."""
    if _try_scheme(host, port, "https", timeout) is not None:
        return "https"
    if _try_scheme(host, port, "http", timeout) is not None:
        return "http"
    return ""

def verify_tls(host: str, port: int, timeout: float = 6.0) -> bool:
    """Return True if the port completes a TLS handshake."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    sock = None
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            return tls.version() is not None
    except (ssl.SSLError, socket.error, OSError):
        return False
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

def _same_host_redirect(original_url: str, location: str) -> bool:
    """True if the redirect Location is the same host as the original URL."""
    if not location:
        return False
    from urllib.parse import urljoin, urlparse
    orig_host = urlparse(original_url).hostname or ""
    dest = urljoin(original_url, location)
    dest_host = urlparse(dest).hostname or ""
    return bool(orig_host) and orig_host.lower() == dest_host.lower()

def curl_probe(url: str, timeout: int, max_time: int,
               command_log: Path | None = None,
               dry_run: bool = False, proxy: str = "",
               follow_same_host: bool = False) -> ProbeResult:
    """Curl the endpoint, capturing status, server, and any redirect Location."""
    from urllib.parse import urlsplit
    parts = urlsplit(url)
    host = parts.hostname or ""
    port = parts.port or (443 if url.startswith("https") else 80)
    res = ProbeResult(host=host, port=port, scheme=url.split("://", 1)[0], url=url)

    cmd = [
        "curl", "-s", "-k",
        "--max-time", str(max_time),
        "--connect-timeout", str(timeout),
        "--retry", "1",
        "-D", "-",
        "-o", "/dev/null",
        "-w", "\n%{http_code}",
    ]
    if proxy:
        cmd += ["-x", proxy]
    cmd.append(url)
    if command_log is not None:
        with open(command_log, "a") as log:
            log.write(" ".join(cmd) + "\n")
    if dry_run:
        res.error = "dry-run"
        return res

    try:
        out = subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                             timeout=max_time + 5)
        lines = out.stdout.splitlines()
        if lines:
            last = lines[-1].strip()
            if last.isdigit():
                res.status = int(last)
        for line in lines:
            low = line.lower()
            if low.startswith("server:"):
                res.server = line.split(":", 1)[1].strip()
            elif low.startswith("location:"):
                res.redirect_location = line.split(":", 1)[1].strip()
        if res.status is not None and 300 <= res.status < 400:
            res.is_redirect = True
            if follow_same_host and _same_host_redirect(url, res.redirect_location):
                from urllib.parse import urljoin
                res.url = urljoin(url, res.redirect_location)
                res.same_host_redirect = True
    except subprocess.TimeoutExpired:
        res.error = "timeout"
    except Exception as e:  # noqa: BLE001
        res.error = str(e)
    return res

def strip_default_port(url: str) -> str:
    """Normalise a URL by dropping a redundant default port."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    scheme = parts.scheme.lower()
    host = parts.hostname or ""
    port = parts.port
    if not host:
        return url
    default = (scheme == "https" and port == 443) or (scheme == "http" and port == 80)
    if port is None or not default:
        return url
    userinfo = ""
    if parts.username:
        userinfo = parts.username
        if parts.password:
            userinfo += f":{parts.password}"
        userinfo += "@"
    netloc = f"{userinfo}{host}"
    return urlunsplit((scheme, netloc, parts.path, parts.query, parts.fragment))

def coagula_web_url(scheme: str, host: str, port: int) -> str:
    """Build a web URL, omitting the port when it's the scheme default."""
    h = f"[{host}]" if (":" in host and not host.startswith("[")) else host
    default = (scheme == "https" and port == 443) or (scheme == "http" and port == 80)
    return f"{scheme}://{h}" if default else f"{scheme}://{h}:{port}"

def probe_endpoint(host: str, port: int, timeout: int, max_time: int,
                   command_log: Path | None = None,
                   dry_run: bool = False, proxy: str = "",
                   follow_same_host: bool = False) -> ProbeResult:
    scheme = confirm_protocol(host, port, timeout=float(timeout)) if not dry_run else "http"
    if not scheme:
        return ProbeResult(host=host, port=port, error="no-http-response")
    url = coagula_web_url(scheme, host, port)
    return curl_probe(url, timeout, max_time, command_log=command_log,
                      dry_run=dry_run, proxy=proxy,
                      follow_same_host=follow_same_host)
