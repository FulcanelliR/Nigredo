"""Tests that API-stage openers follow same-host but not off-host redirects."""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from prima_materia.apispec_tool import _fetch
from prima_materia.graphql_tool import _post_introspection
from prima_materia.apiproto_tool import _opener, _get

hits: list[str] = []


class _H(BaseHTTPRequestHandler):
    def _handle(self):
        hits.append(self.path)
        port = self.server.server_address[1]
        if self.path.endswith("/same"):
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{port}/samedest")
            self.end_headers()
        elif self.path.endswith("/cross"):
            # different hostname
            self.send_response(302)
            self.send_header("Location", f"http://localhost:{port}/crossdest")
            self.end_headers()
        else:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"OK")

    do_GET = _handle
    do_POST = _handle

    def log_message(self, *a):
        pass


def test_same_host_followed_offhost_blocked():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    base = f"http://127.0.0.1:{port}"
    try:
        _fetch(f"{base}/same")                 # apispec GET  -> same-host hop
        _fetch(f"{base}/cross")                # apispec GET  -> off-host hop
        _post_introspection(f"{base}/cross")   # graphql POST -> off-host hop
        _get(_opener(""), f"{base}/cross")     # apiproto GET -> off-host hop
    finally:
        srv.shutdown()
    assert "/samedest" in hits, "a same-host redirect must be followed (spec discovery)"
    assert "/crossdest" not in hits, \
        "an off-host redirect was followed (scope leak)"


if __name__ == "__main__":
    test_same_host_followed_offhost_blocked()
    print("test_redirect_nofollow: all passed")
