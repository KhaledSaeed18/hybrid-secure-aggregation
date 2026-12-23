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

from secagg import webserver
from secagg.site import FILES, PAGE_DIRECTORY, ROUNDS, index
from secagg.webserver import create_server, page_url

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "run_web.py"


@pytest.fixture(scope="module")
def server():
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


@pytest.mark.parametrize("name", FILES)
def test_the_files_of_the_site(server, name):
    response, body = request(server, f"/{name}")
    assert response.status == 200 and body == (PAGE_DIRECTORY / name).read_bytes()
    assert response.getheader("Content-Type") == FILES[name]


def test_the_bare_address_shows_the_first_page(server):
    _, body = request(server, "/")
    assert body == (PAGE_DIRECTORY / "index.html").read_bytes()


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
    "/page/index.html", "/../webserver.py", "/%2e%2e/webserver.py", "/style.css/",
    "/icons-license.txt", "/~/.secagg/client1.key", "/rounds", "/rounds/",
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


# --- the files of the page


# --- the script


# A shell starts its background jobs with Ctrl-C ignored, and a child process inherits that. This
# puts the normal handling back, so the test does not depend on how pytest was started.
WITH_CTRL_C = """
import runpy, signal, sys
signal.signal(signal.SIGINT, signal.default_int_handler)
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
"""


def test_run_web_serves_until_ctrl_c():
    process = subprocess.Popen(
        [sys.executable, "-B", "-c", WITH_CTRL_C, str(SCRIPT), "--port", "0"],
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
def test_run_web_reports_a_port_that_it_cannot_use(port):
    with socket.create_server(("127.0.0.1", 0)) as other:
        port = str(other.getsockname()[1]) if port == "taken" else port
        done = subprocess.run([sys.executable, "-B", str(SCRIPT), "--port", port],
                              capture_output=True, text=True, timeout=30)
    assert done.returncode == 1 and done.stdout == ""
    assert done.stderr.startswith("error: ") and done.stderr.count("\n") == 1
