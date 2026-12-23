"""The local web server of the demonstration page (design specification, section 12c, DS-26).

It serves a few fixed files and two JSON answers on 127.0.0.1, and it has no other function.
"""

import json
import pathlib
import socketserver
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

from secagg.replay import catalogue, replay

HOST = "127.0.0.1"
PAGE_DIRECTORY = pathlib.Path(__file__).resolve().parent / "page"
# The only files there are. A path of a request is looked up here and never becomes a file name.
FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    "/icons.svg": ("icons.svg", "image/svg+xml"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/dom.js": ("dom.js", "text/javascript; charset=utf-8"),
    "/round.js": ("round.js", "text/javascript; charset=utf-8"),
    "/stage.js": ("stage.js", "text/javascript; charset=utf-8"),
}
HEADERS = {
    # Nothing from another origin, no inline script, and no frame around the page. The page
    # draws its small pictures itself and uses them as data: images.
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; "
    "connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; "
    "frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


class PageServer(ThreadingHTTPServer):
    """A server on the loopback address that runs one round at a time."""

    daemon_threads = True

    def __init__(self, port: int):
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


class PageHandler(BaseHTTPRequestHandler):
    """Answers GET requests. The base class refuses every other method with status 501."""

    timeout = 10  # seconds, for a connection that says nothing

    def do_GET(self):
        """Answer one request from this computer's own browser."""
        if self.headers.get("Host") not in self.server.own_hosts:
            return self._send_json(403, {"error": "unknown host"})
        if self.headers.get("Sec-Fetch-Site") == "cross-site":
            return self._send_json(403, {"error": "request from another site"})
        url = urlsplit(self.path)
        if url.path in FILES:
            name, content_type = FILES[url.path]
            return self._send(200, content_type, (PAGE_DIRECTORY / name).read_bytes())
        if url.path == "/api/scenarios":
            return self._send_json(200, catalogue())
        if url.path == "/api/run":
            return self._run(url.query)
        return self._send_json(404, {"error": "not found"})

    def _run(self, query: str) -> None:
        """Run the scenario that the query names and send what happened."""
        try:
            wanted = dict(parse_qsl(query))
            scenario, target_id = wanted.get("scenario", ""), int(wanted.get("target", "1"))
            with self.server.round_lock:
                answer = replay(scenario, target_id)
        except ValueError as error:
            return self._send_json(400, {"error": str(error)})
        return self._send_json(200, answer)

    def _send_json(self, status: int, content) -> None:
        self._send(status, "application/json", json.dumps(content).encode())

    def _send(self, status: int, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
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
