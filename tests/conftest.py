"""Shared fixtures: local HTTP and HTTPS servers (no external network).

The HTTP fixture serves two paths:
  /good — full security headers + a properly flagged cookie
  /bad  — no security headers + an unflagged cookie + Server disclosure

The HTTPS fixture serves /good over TLS with a self-signed test
certificate (generated fresh at test time with openssl, CN=localhost).
No private key is committed to this repo: a test key must never be
shipped, and GitHub blocks pushes containing one.
"""

from __future__ import annotations

import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

GOOD_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
    "Content-Security-Policy": "default-src 'self'; object-src 'none'; base-uri 'self'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}

BAD_HEADERS = {
    "Server": "Apache/2.4.41 (Ubuntu)",
    "X-Powered-By": "PHP/7.4.3",
}


def make_handler(extra_headers: dict, cookies: list[str]):
    class Handler(BaseHTTPRequestHandler):
        def version_string(self):
            # Suppress the default "BaseHTTP/..." Server header so the
            # fixture controls exactly which headers are sent.
            return ""

        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.path == "/good":
                headers = GOOD_HEADERS
                cookies_out = ["session=abc123; Secure; HttpOnly; SameSite=Lax"]
            else:
                headers = BAD_HEADERS
                cookies_out = ["session=abc123"]
            self.send_response(200)
            for key, value in headers.items():
                self.send_header(key, value)
            for cookie in cookies_out:
                self.send_header("Set-Cookie", cookie)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

    return Handler


def _start(server: ThreadingHTTPServer) -> str:
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return f"http://127.0.0.1:{server.server_address[1]}"


@pytest.fixture(scope="module")
def http_base():
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler({}, []))
    try:
        yield _start(server)
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture(scope="module")
def https_base(tmp_path_factory):
    # Fresh self-signed cert+key per test session (openssl is present on
    # CI runners and dev machines). Never commit a test private key.
    tmp = tmp_path_factory.mktemp("tls")
    key = tmp / "key.pem"
    cert = tmp / "cert.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048",
         "-keyout", str(key), "-out", str(cert),
         "-days", "365", "-nodes", "-subj", "/CN=localhost"],
        check=True, capture_output=True,
    )
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert), str(key))
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler({}, []))
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"https://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
