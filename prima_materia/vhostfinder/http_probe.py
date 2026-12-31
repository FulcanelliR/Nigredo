"""Transport and probe layer."""

from __future__ import annotations

import http.client
import socket
import ssl
from dataclasses import dataclass, field
from typing import Optional

DEFAULT_USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
DEFAULT_MAX_BODY = 200_000


@dataclass
class RawResponse:
    """A parsed HTTP response, before any vhost-specific interpretation."""

    status: int
    reason: str
    headers: list[tuple[str, str]]
    body: bytes
    # SNI requested on the wire (None for plain HTTP)
    sni_sent: Optional[str] = None
    # wire protocol: "http/1.1" or "h2"
    negotiated_protocol: Optional[str] = None

    def header(self, name: str) -> Optional[str]:
        low = name.lower()
        for key, value in self.headers:
            if key.lower() == low:
                return value
        return None


@dataclass
class ProbeResult:
    """A response reduced to the fields the comparison cares about."""

    ip: str
    host: str
    scheme: str
    port: int
    ok: bool
    status: Optional[int] = None
    reason: str = ""
    content_length: int = 0
    location: Optional[str] = None
    title: Optional[str] = None
    body_text: str = ""
    sni_sent: Optional[str] = None
    negotiated_protocol: Optional[str] = None
    error: Optional[str] = None


class Transport:
    """Interface for the network seam. Implement exchange()."""

    def exchange(
        self,
        ip: str,
        port: int,
        use_tls: bool,
        sni: Optional[str],
        host: str,
        method: str,
        path: str,
        timeout: float,
        verify_tls: bool,
        http2: bool = False,
    ) -> RawResponse:
        raise NotImplementedError


class _SNIHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection that connects to an IP but sets SNI to a chosen name."""

    def __init__(self, ip: str, port: int, sni: Optional[str], context: ssl.SSLContext, timeout: float):
        super().__init__(ip, port, timeout=timeout, context=context)
        self._sni = sni

    def connect(self) -> None:  # noqa: D401
        sock = socket.create_connection((self.host, self.port), self.timeout)
        # server_hostname sets the SNI
        self.sock = self._context.wrap_socket(sock, server_hostname=self._sni)


def _build_tls_context(verify_tls: bool, alpn: Optional[list[str]] = None) -> ssl.SSLContext:
    context = ssl.create_default_context()
    if not verify_tls:
        # recon default: skip cert verification
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    if alpn:
        # offer ALPN protocols
        try:
            context.set_alpn_protocols(alpn)
        except NotImplementedError:
            pass
    return context


class SocketTransport(Transport):
    """Real transport over http.client plus ssl."""

    def __init__(self, user_agent: str = DEFAULT_USER_AGENT, max_body: int = DEFAULT_MAX_BODY):
        self.user_agent = user_agent
        self.max_body = max_body

    def exchange(
        self,
        ip: str,
        port: int,
        use_tls: bool,
        sni: Optional[str],
        host: str,
        method: str,
        path: str,
        timeout: float,
        verify_tls: bool,
        http2: bool = False,
    ) -> RawResponse:
        if use_tls and http2:
            # open and wrap the socket to offer ALPN
            ssock, negotiated = self._open_tls(
                ip, port, sni, verify_tls, timeout, alpn=["h2", "http/1.1"]
            )
            try:
                if negotiated == "h2":
                    return self._h2_exchange(ssock, host, method, path, sni, timeout)
                # no h2: reuse the wrapped socket for HTTP/1.1
                return self._h1_over_socket(
                    ssock, ip, port, host, method, path, sni
                )
            finally:
                try:
                    ssock.close()
                except OSError:
                    pass

        # default HTTP/1.1 path
        conn: http.client.HTTPConnection
        if use_tls:
            context = _build_tls_context(verify_tls)
            conn = _SNIHTTPSConnection(ip, port, sni, context, timeout)
        else:
            conn = http.client.HTTPConnection(ip, port, timeout=timeout)

        try:
            return self._h1_request(conn, host, method, path, sni if use_tls else None)
        finally:
            conn.close()

    # --- HTTP/1.1 helpers ---------------------------------------------------

    def _h1_headers(self, host: str) -> dict:
        # set Host explicitly and request an uncompressed body
        return {
            "Host": host,
            "User-Agent": self.user_agent,
            "Accept": "*/*",
            "Accept-Encoding": "identity",
            "Connection": "close",
        }

    def _h1_request(
        self,
        conn: http.client.HTTPConnection,
        host: str,
        method: str,
        path: str,
        sni: Optional[str],
    ) -> RawResponse:
        conn.request(method, path, headers=self._h1_headers(host))
        resp = conn.getresponse()
        body = resp.read(self.max_body)
        return RawResponse(
            status=resp.status,
            reason=resp.reason,
            headers=resp.getheaders(),
            body=body,
            sni_sent=sni,
            negotiated_protocol="http/1.1",
        )

    def _h1_over_socket(
        self,
        ssock,
        ip: str,
        port: int,
        host: str,
        method: str,
        path: str,
        sni: Optional[str],
    ) -> RawResponse:
        # HTTP/1.1 over the already-wrapped socket
        conn = http.client.HTTPConnection(ip, port)
        conn.sock = ssock
        return self._h1_request(conn, host, method, path, sni)

    # --- TLS + HTTP/2 helpers ----------------------------------------------

    def _open_tls(
        self,
        ip: str,
        port: int,
        sni: Optional[str],
        verify_tls: bool,
        timeout: float,
        alpn: Optional[list[str]],
    ):
        """Connect to the IP and TLS-wrap with SNI = sni; return (ssock, alpn)."""

        context = _build_tls_context(verify_tls, alpn=alpn)
        raw = socket.create_connection((ip, port), timeout)
        try:
            ssock = context.wrap_socket(raw, server_hostname=sni)
        except Exception:
            raw.close()
            raise
        try:
            ssock.settimeout(timeout)
        except OSError:
            pass
        return ssock, ssock.selected_alpn_protocol()

    def _h2_exchange(
        self,
        ssock,
        host: str,
        method: str,
        path: str,
        sni: Optional[str],
        timeout: float = 30.0,
    ) -> RawResponse:
        """Drive one HTTP/2 request/response over an already-wrapped socket."""

        # lazy import, only needed for h2
        import h2.config
        import h2.connection
        import h2.events

        config = h2.config.H2Configuration(client_side=True, header_encoding="utf-8")
        conn = h2.connection.H2Connection(config=config)
        conn.initiate_connection()
        ssock.sendall(conn.data_to_send())

        stream_id = conn.get_next_available_stream_id()
        request_headers = [
            (":method", method),
            (":scheme", "https"),
            (":authority", host),
            (":path", path),
            ("user-agent", self.user_agent),
            ("accept", "*/*"),
            ("accept-encoding", "identity"),
        ]
        conn.send_headers(stream_id, request_headers, end_stream=True)
        ssock.sendall(conn.data_to_send())

        status: Optional[int] = None
        resp_headers: list[tuple[str, str]] = []
        body = bytearray()
        done = False

        # overall deadline + raw-byte cap
        import time
        deadline = time.monotonic() + max(timeout, 1.0) * 5
        raw_cap = max(self.max_body * 4, 4 * 1024 * 1024)
        raw_bytes = 0

        while not done:
            if time.monotonic() > deadline or raw_bytes > raw_cap:
                break
            data = ssock.recv(65536)
            if not data:
                break
            raw_bytes += len(data)
            events = conn.receive_data(data)
            for event in events:
                if isinstance(event, h2.events.ResponseReceived):
                    for name, value in event.headers:
                        if name == ":status":
                            try:
                                status = int(value)
                            except ValueError:
                                status = 0
                        elif not name.startswith(":"):
                            resp_headers.append((name, value))
                elif isinstance(event, h2.events.DataReceived):
                    body.extend(event.data)
                    conn.acknowledge_received_data(
                        event.flow_controlled_length, event.stream_id
                    )
                    if len(body) >= self.max_body:
                        done = True
                elif isinstance(event, h2.events.StreamEnded):
                    done = True
                elif isinstance(event, h2.events.ConnectionTerminated):
                    done = True
            out = conn.data_to_send()
            if out:
                ssock.sendall(out)

        try:
            conn.close_connection()
            out = conn.data_to_send()
            if out:
                ssock.sendall(out)
        except Exception:  # noqa: BLE001
            pass

        return RawResponse(
            status=status or 0,
            reason="",
            headers=resp_headers,
            body=bytes(body[: self.max_body]),
            sni_sent=sni,
            negotiated_protocol="h2",
        )


def _decode_body(body: bytes, headers: list[tuple[str, str]]) -> str:
    charset = "utf-8"
    for key, value in headers:
        if key.lower() == "content-type" and "charset=" in value.lower():
            charset = value.lower().split("charset=", 1)[1].split(";")[0].strip() or "utf-8"
            break
    try:
        return body.decode(charset, errors="replace")
    except (LookupError, ValueError):
        return body.decode("utf-8", errors="replace")


def probe(
    transport: Transport,
    ip: str,
    host: str,
    scheme: str,
    port: int,
    *,
    timeout: float = 10.0,
    follow_redirects: bool = False,
    sni: Optional[str] = None,
    verify_tls: bool = False,
    http2: bool = False,
    max_redirects: int = 3,
) -> ProbeResult:
    """Probe one (ip, host, scheme, port) and reduce the response."""

    use_tls = scheme == "https"
    effective_sni = (sni if sni is not None else host) if use_tls else None

    from .compare import extract_title  # local import avoids import cycle

    seen_hosts = 0
    cur_host = host
    cur_scheme = scheme
    cur_port = port
    cur_path = "/"
    last_raw: Optional[RawResponse] = None

    while True:
        use_tls = cur_scheme == "https"
        cur_sni = (sni if sni is not None else cur_host) if use_tls else None
        try:
            raw = transport.exchange(
                ip=ip,
                port=cur_port,
                use_tls=use_tls,
                sni=cur_sni,
                host=cur_host,
                method="GET",
                path=cur_path,
                timeout=timeout,
                verify_tls=verify_tls,
                http2=http2,
            )
        except Exception as exc:  # noqa: BLE001
            return ProbeResult(
                ip=ip,
                host=host,
                scheme=scheme,
                port=port,
                ok=False,
                error=f"{type(exc).__name__}: {exc}",
                sni_sent=effective_sni,
            )

        last_raw = raw
        location = raw.header("location")
        is_redirect = raw.status in (301, 302, 303, 307, 308) and location is not None
        if follow_redirects and is_redirect and seen_hosts < max_redirects:
            seen_hosts += 1
            # only follow same-endpoint relative redirects
            if location.startswith("/"):
                cur_path = location
                continue
        break

    assert last_raw is not None
    body_text = _decode_body(last_raw.body, last_raw.headers)
    cl_header = last_raw.header("content-length")
    try:
        content_length = int(cl_header) if cl_header is not None else len(last_raw.body)
    except ValueError:
        content_length = len(last_raw.body)

    return ProbeResult(
        ip=ip,
        host=host,
        scheme=scheme,
        port=port,
        ok=True,
        status=last_raw.status,
        reason=last_raw.reason,
        content_length=content_length,
        location=last_raw.header("location"),
        title=extract_title(body_text),
        body_text=body_text,
        sni_sent=effective_sni,
        negotiated_protocol=last_raw.negotiated_protocol,
    )
