"""webserver.py and run_web.py (design section 12c, rule DS-26)."""
import http.client
import json
import os
import re
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from secagg import site, webserver
from secagg.site import ROUNDS, index
from secagg.webserver import DOCS_POLICY, POLICY, SEARCH_POLICY, create_server, page_url

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "run_web.py"


# A small build, so that these tests need no Node.js. Each file has its own name as its content.
PAGES = {
    "index.html": "text/html; charset=utf-8",
    "simulation.html": "text/html; charset=utf-8",
    "docs.html": "text/html; charset=utf-8",
    "404.html": "text/html; charset=utf-8",
    "docs/reference/security.html": "text/html; charset=utf-8",
    "_astro/home.CcZ1.js": "text/javascript; charset=utf-8",
    "_astro/style.B2-x.css": "text/css; charset=utf-8",
    "icons.svg": "image/svg+xml",
    "familjen-grotesk.woff2": "font/woff2",
    "pagefind/wasm.en.pagefind": "application/octet-stream",
}


@pytest.fixture(scope="module")
def build(tmp_path_factory):
    directory = tmp_path_factory.mktemp("web") / "dist"
    for name in PAGES:
        (directory / name).parent.mkdir(parents=True, exist_ok=True)
        (directory / name).write_text(name)
    (directory.parent / "outside.txt").write_text("not part of the site")
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(site, "PAGE_DIRECTORY", directory)
        patch.setattr(webserver, "PAGE_DIRECTORY", directory)
        yield directory


@pytest.fixture(scope="module")
def server(build):
    with create_server(0) as running:
        thread = threading.Thread(target=running.serve_forever, args=(0.05,))
        thread.start()
        yield running
        running.shutdown()
        thread.join()


@pytest.fixture
def quick_replay(monkeypatch):
    """Replace the round by a note of what was asked for."""
    calls = []

    def fake(scenario, target_id):
        calls.append((scenario, target_id))
        return {"ran": scenario, "target": target_id}

    monkeypatch.setattr(webserver, "replay", fake)
    return calls


def request(server, path, *, method="GET", headers=None):
    connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=20)
    try:
        connection.request(method, path, headers=headers or {})
        response = connection.getresponse()
        return response, response.read()
    finally:
        connection.close()


def test_it_listens_on_the_loopback_address_only(server):
    assert server.server_address[0] == "127.0.0.1"
    assert page_url(server) == f"http://127.0.0.1:{server.server_port}/"


@pytest.mark.parametrize("name", PAGES)
def test_the_files_of_the_site(server, name):
    response, body = request(server, f"/{name}")
    assert response.status == 200 and body == name.encode()
    assert response.getheader("Content-Type") == PAGES[name]


def test_without_a_build_there_is_no_server(monkeypatch, tmp_path):
    monkeypatch.setattr(site, "PAGE_DIRECTORY", tmp_path)
    with pytest.raises(ValueError, match="npm run build"):
        create_server(0)


@pytest.mark.parametrize("name", [name for name in PAGES if name.endswith(".html")])
def test_only_the_documentation_brings_its_own_policy(server, name):
    """Its pages have inline scripts, so their own policy names the hash of each one."""
    response, _ = request(server, f"/{name}")
    own = name.startswith("docs") or name == "404.html"
    assert response.getheader("Content-Security-Policy") == (DOCS_POLICY if own else POLICY)
    assert "frame-ancestors 'none'" in DOCS_POLICY


def test_only_the_search_may_run_webassembly(server):
    """Its worker has the policy that comes with its own file, not that of the page."""
    response, _ = request(server, "/pagefind/wasm.en.pagefind")
    assert response.getheader("Content-Security-Policy") == SEARCH_POLICY
    assert "'wasm-unsafe-eval'" in SEARCH_POLICY and "wasm" not in POLICY


def test_the_bare_address_shows_the_first_page(server):
    _, body = request(server, "/")
    assert body == b"index.html"


@pytest.mark.parametrize("path", ["/", "/rounds/index.json", "/nothing"])
def test_every_answer_has_the_protective_headers(server, path):
    response, _ = request(server, path)
    policy = response.getheader("Content-Security-Policy")
    assert "default-src 'none'" in policy and "frame-ancestors 'none'" in policy
    assert "unsafe" not in policy and "*" not in policy
    assert response.getheader("X-Content-Type-Options") == "nosniff"
    assert response.getheader("Cache-Control") == "no-store"
    assert response.getheader("Access-Control-Allow-Origin") is None
    assert "Python" not in response.getheader("Server")


def test_the_scenarios(server):
    """The rounds of this server are new, not recorded."""
    response, body = request(server, "/rounds/index.json")
    assert response.status == 200 and json.loads(body) == index()
    assert json.loads(body)["recorded"] is None


def test_a_real_round_over_http(server):
    response, body = request(server, "/rounds/attack-3.json")
    answer = json.loads(body)
    assert response.status == 200 and answer["target"] == 3
    assert answer["result"]["as_expected"] is True


@pytest.mark.parametrize("name", ROUNDS)
def test_each_name_runs_its_round(server, quick_replay, name):
    response, body = request(server, f"/{name}")
    assert response.status == 200 and quick_replay == [ROUNDS[name]]
    assert json.loads(body) == {"ran": ROUNDS[name][0], "target": ROUNDS[name][1]}


@pytest.mark.parametrize("path", [
    "/page/index.html", "/../webserver.py", "/%2e%2e/webserver.py", "/icons.svg/",
    "/../outside.txt", "/docs", "/docs/", "/_astro/", "/~/.secagg/client1.key", "/rounds", "/rounds/",
    "/rounds/unknown-1.json", "/rounds/attack-0.json", "/rounds/attack-6.json",
    "/rounds/attack.json", "/rounds/honest-2.json", "/rounds/../rounds/attack-1.json",
    "/rounds/attack-" + "9" * 5000 + ".json",
])
def test_any_other_path_gets_status_404(server, quick_replay, path):
    response, body = request(server, path)
    assert response.status == 404 and json.loads(body) == {"error": "not found"}
    assert quick_replay == []


@pytest.mark.parametrize("host", ["evil.example", "127.0.0.1", "localhost:1", "",
                                  "127.0.0.1.evil.example"])
@pytest.mark.parametrize("path", ["/", "/rounds/honest-1.json"])
def test_a_foreign_host_is_refused(server, quick_replay, host, path):
    """DNS rebinding: the name of another site can lead here, but the Host field tells."""
    response, _ = request(server, path, headers={"Host": host})
    assert response.status == 403 and quick_replay == []


def test_localhost_is_a_name_of_its_own(server):
    response, _ = request(server, "/", headers={"Host": f"localhost:{server.server_port}"})
    assert response.status == 200


def test_a_request_from_another_site_is_refused(server, quick_replay):
    path = "/rounds/honest-1.json"
    response, _ = request(server, path, headers={"Sec-Fetch-Site": "cross-site"})
    assert response.status == 403 and quick_replay == []
    response, _ = request(server, path, headers={"Sec-Fetch-Site": "same-origin"})
    assert response.status == 200


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "HEAD", "OPTIONS"])
def test_only_get_is_answered(server, quick_replay, method):
    response, _ = request(server, "/rounds/honest-1.json", method=method)
    assert response.status == 501 and quick_replay == []


def test_one_round_runs_at_a_time(server, monkeypatch):
    running, most = 0, 0

    def slow(scenario, target_id):
        nonlocal running, most
        running += 1
        most = max(most, running)
        time.sleep(0.05)
        running -= 1
        return {}

    monkeypatch.setattr(webserver, "replay", slow)
    threads = [threading.Thread(target=request, args=(server, "/rounds/honest-1.json"))
               for _ in range(5)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert most == 1


def test_an_address_that_cannot_be_parsed_gets_status_404(server, quick_replay):
    with socket.create_connection(("127.0.0.1", server.server_port), timeout=20) as sock:
        host = f"127.0.0.1:{server.server_port}"
        sock.sendall(f"GET http://[ HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
        assert sock.recv(100).split()[1:2] == [b"404"]
    assert quick_replay == []


@pytest.mark.parametrize("error, silent", [
    (BrokenPipeError(), True), (ConnectionResetError(), True), (TimeoutError(), True),
    (FileNotFoundError(), False), (ValueError(), False),
])
def test_only_a_lost_connection_is_no_error(server, capsys, error, silent):
    """A browser that leaves before its answer is normal. A mistake in the program is not."""
    try:
        raise error
    except Exception:
        server.handle_error(None, ("127.0.0.1", 1))
    assert (capsys.readouterr().err == "") is silent


def test_no_round_runs_for_a_browser_that_has_left(server, quick_replay):
    """Otherwise a page that is reloaded a few times waits for all the rounds before it."""
    with server.round_lock:  # a round is running, so the request has to wait
        with socket.create_connection(("127.0.0.1", server.server_port)) as sock:
            host = f"127.0.0.1:{server.server_port}"
            sock.sendall(f"GET /rounds/attack-3.json HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
            time.sleep(0.3)  # let the server read it
        time.sleep(0.1)
    request(server, "/rounds/honest-1.json")
    assert quick_replay == [("honest", 1)]


# --- the script


# A shell starts its background jobs with Ctrl-C ignored, and a child process inherits that. This
# puts the normal handling back, so the test does not depend on how pytest was started. It also
# replaces the build of the pages.
WITH_CTRL_C = """
import pathlib, runpy, signal, sys
signal.signal(signal.SIGINT, signal.default_int_handler)
script, build = sys.argv[1:3]
sys.path.insert(0, str(pathlib.Path(script).parents[1] / "src"))
from secagg import site, webserver
site.PAGE_DIRECTORY = webserver.PAGE_DIRECTORY = pathlib.Path(build)
sys.argv = [script, *sys.argv[3:]]
runpy.run_path(sys.argv[0], run_name="__main__")
"""


def test_run_web_serves_until_ctrl_c(build):
    process = subprocess.Popen(
        [sys.executable, "-B", "-c", WITH_CTRL_C, str(SCRIPT), str(build), "--port", "0"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=os.environ.copy(),
    )
    try:
        line = process.stdout.readline()
        address = re.fullmatch(r"page: http://127\.0\.0\.1:(\d+)/ \(stop with Ctrl-C\)\n", line)
        port = int(address[1])
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
        connection.request("GET", "/")
        assert connection.getresponse().status == 200
        connection.close()
        process.send_signal(signal.SIGINT)
        _, errors = process.communicate(timeout=20)
        assert process.returncode == 0 and errors == ""
    finally:
        process.kill()
        process.wait()


@pytest.mark.parametrize("port", ["taken", "70000"])
def test_run_web_reports_a_port_that_it_cannot_use(build, port):
    with socket.create_server(("127.0.0.1", 0)) as other:
        port = str(other.getsockname()[1]) if port == "taken" else port
        done = subprocess.run(
            [sys.executable, "-B", "-c", WITH_CTRL_C, str(SCRIPT), str(build), "--port", port],
            capture_output=True, text=True, timeout=30,
        )
    assert done.returncode == 1 and done.stdout == ""
    assert done.stderr.startswith("error: ") and done.stderr.count("\n") == 1
