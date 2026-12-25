"""The local web server of the web site (design specification, section 12c, DS-26).

It serves the fixed files of the site and runs its rounds on 127.0.0.1. It has no other function.
"""

import json
import re
import select
import socket
import socketserver
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from secagg.replay import replay
from secagg.site import INDEX, PAGE_DIRECTORY, ROUNDS, files, index

HOST = "127.0.0.1"
# Nothing from another origin, no inline script, and no frame around a page. The pages draw their
# small pictures themselves and use them as data: images. The font is their own.
POLICY = (
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    "img-src 'self' data:; font-src 'self'; base-uri 'none'; form-action 'none'; "
    "frame-ancestors 'none'"
)
# A page of the documentation has small inline scripts and carries its own policy, which names the
# hash of each (web/scripts/docs-policy.mjs). A browser applies both policies, so this one adds
# only what a page cannot say itself.
DOCS_POLICY = "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
# The search of the documentation is WebAssembly in a worker, and a worker has the policy of its file.
SEARCH_POLICY = POLICY.replace("script-src 'self'", "script-src 'self' 'wasm-unsafe-eval'")
HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def policy(name: str) -> str:
    """Return the content security policy for the answer to a name."""
    if name.startswith("pagefind/"):
        return SEARCH_POLICY
    is_docs = name in ("docs.html", "404.html") or re.fullmatch(r"docs/.+\.html", name)
    return DOCS_POLICY if is_docs else POLICY


class PageServer(ThreadingHTTPServer):
    """A server on the loopback address that runs one round at a time."""

    daemon_threads = True

    def __init__(self, port: int):
        self.files = files()  # fixed from here on
        super().__init__((HOST, port), PageHandler)
        self.round_lock = threading.Lock()
        names = (HOST, "localhost")
        self.own_hosts = {f"{name}:{self.server_port}" for name in names}
        if self.server_port == 80:
            self.own_hosts |= set(names)  # a browser leaves the default port out

    def server_bind(self):
        """Bind without the name lookup of HTTPServer, which can take seconds."""
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address

    def handle_error(self, request, client_address):
        """Stay silent if the browser has left before its answer. Show any other error."""
        if not isinstance(sys.exception(), (ConnectionError, TimeoutError)):
            super().handle_error(request, client_address)


class PageHandler(BaseHTTPRequestHandler):
    """Answers GET requests. The base class refuses every other method with status 501."""

    timeout = 10  # seconds, for a connection that says nothing

    def do_GET(self):
        """Answer one request from this computer's own browser."""
        if self.headers.get("Host") not in self.server.own_hosts:
            return self._send_json(403, {"error": "unknown host"})
        if self.headers.get("Sec-Fetch-Site") == "cross-site":
            return self._send_json(403, {"error": "request from another site"})
        # The path is looked up in fixed lists and never becomes a file name by itself.
        name = self.path.partition("?")[0].removeprefix("/") or "index.html"
        if name in self.server.files:
            body = (PAGE_DIRECTORY / name).read_bytes()
            return self._send(200, self.server.files[name], body, policy(name))
        if name == INDEX:
            return self._send_json(200, index())
        if name in ROUNDS:
            with self.server.round_lock:
                if self._browser_has_left():  # while this request waited for its turn
                    return None
                answer = replay(*ROUNDS[name])
            return self._send_json(200, answer)
        return self._send_json(404, {"error": "not found"})

    def _browser_has_left(self) -> bool:
        """Say whether the other side has closed the connection."""
        readable, _, _ = select.select([self.connection], [], [], 0)
        return bool(readable) and not self.connection.recv(1, socket.MSG_PEEK)

    def _send_json(self, status: int, content) -> None:
        self._send(status, "application/json", json.dumps(content).encode())

    def _send(self, status: int, content_type: str, body: bytes,
              content_policy: str = POLICY) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Security-Policy", content_policy)
        for name, value in HEADERS.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def version_string(self) -> str:
        """Name the program without the version of Python."""
        return "secagg"

    def log_message(self, format, *args):
        """Stay silent. The terminal shows only the address of the page."""


def create_server(port: int) -> PageServer:
    """Return a server that listens on 127.0.0.1. Port 0 picks a free port."""
    return PageServer(port)


def page_url(server: PageServer) -> str:
    """Return the address of the page."""
    return f"http://{HOST}:{server.server_port}/"
