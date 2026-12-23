"""webserver.py, the files of the page and run_web.py (design section 12c, rule DS-26)."""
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
from secagg.replay import catalogue
from secagg.webserver import FILES, PAGE_DIRECTORY, create_server, page_url
from secagg.wire import MsgType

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
        if scenario != "honest" or target_id not in range(1, 6):
            raise ValueError("unknown scenario")
        return {"ran": scenario}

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


@pytest.mark.parametrize("path", FILES)
def test_the_files_of_the_page(server, path):
    response, body = request(server, path)
    name, content_type = FILES[path]
    assert response.status == 200 and body == (PAGE_DIRECTORY / name).read_bytes()
    assert response.getheader("Content-Type") == content_type


@pytest.mark.parametrize("path", ["/", "/api/scenarios", "/nothing"])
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
    response, body = request(server, "/api/scenarios")
    assert response.status == 200 and json.loads(body) == catalogue()


def test_a_real_round_over_http(server):
    response, body = request(server, "/api/run?scenario=attack&target=3")
    answer = json.loads(body)
    assert response.status == 200 and answer["target"] == 3
    assert answer["result"]["as_expected"] is True


def test_the_target_may_be_left_out(server, quick_replay):
    response, body = request(server, "/api/run?scenario=honest")
    assert response.status == 200 and json.loads(body) == {"ran": "honest"}
    assert quick_replay == [("honest", 1)]


@pytest.mark.parametrize("query", [
    "", "scenario=", "scenario=x", "scenario=honest&target=0", "scenario=honest&target=6",
    "scenario=honest&target=one", "scenario=honest&target=1.5",
    "scenario=honest&target=" + "9" * 5000,
])
def test_a_wrong_question_gets_status_400(server, quick_replay, query):
    response, body = request(server, f"/api/run?{query}")
    assert response.status == 400 and set(json.loads(body)) == {"error"}


@pytest.mark.parametrize("path", [
    "/index.html", "/page/app.js", "/../webserver.py", "/%2e%2e/webserver.py",
    "/style.css/", "/api", "/api/run/", "/~/.secagg/client1.key",
])
def test_any_other_path_gets_status_404(server, path):
    response, body = request(server, path)
    assert response.status == 404 and json.loads(body) == {"error": "not found"}


@pytest.mark.parametrize("host", ["evil.example", "127.0.0.1", "localhost:1", "",
                                  "127.0.0.1.evil.example"])
@pytest.mark.parametrize("path", ["/", "/api/run?scenario=honest"])
def test_a_foreign_host_is_refused(server, quick_replay, host, path):
    """DNS rebinding: the name of another site can lead here, but the Host field tells."""
    response, _ = request(server, path, headers={"Host": host})
    assert response.status == 403 and quick_replay == []


def test_localhost_is_a_name_of_its_own(server):
    response, _ = request(server, "/", headers={"Host": f"localhost:{server.server_port}"})
    assert response.status == 200


def test_a_request_from_another_site_is_refused(server, quick_replay):
    path = "/api/run?scenario=honest"
    response, _ = request(server, path, headers={"Sec-Fetch-Site": "cross-site"})
    assert response.status == 403 and quick_replay == []
    response, _ = request(server, path, headers={"Sec-Fetch-Site": "same-origin"})
    assert response.status == 200


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "HEAD", "OPTIONS"])
def test_only_get_is_answered(server, quick_replay, method):
    response, _ = request(server, "/api/run?scenario=honest", method=method)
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
    threads = [threading.Thread(target=request, args=(server, "/api/run?scenario=honest"))
               for _ in range(5)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert most == 1


# --- the files of the page


def page_file(name):
    return (PAGE_DIRECTORY / name).read_text(encoding="utf-8")


def all_scripts():
    return "\n".join(page_file(name) for name, _ in FILES.values() if name.endswith(".js"))


def test_the_page_names_no_other_origin():
    for name, _ in FILES.values():
        addresses = re.findall(r"(?:https?:)?//[\w.-]+\.\w+[\w./-]*", page_file(name))
        assert set(addresses) <= {"http://www.w3.org/2000/svg"}, name
        assert "@import" not in page_file(name) and "url(" not in page_file(name)


def test_the_page_has_no_inline_code():
    """The content security policy would block it."""
    page = page_file("index.html")
    assert re.findall(r"<script[^>]*>", page) == ['<script src="/app.js" type="module">']
    assert "<style" not in page and " style=" not in page and not re.search(r"\son\w+=", page)
    assert "innerHTML" not in all_scripts() and "eval(" not in all_scripts()


def test_every_element_that_the_script_asks_for_exists():
    ids = set(re.findall(r'id="([\w-]+)"', page_file("index.html")))
    wanted = set(re.findall(r'\$\("([\w-]+)"\)', all_scripts()))
    assert wanted and wanted <= ids


def test_the_scripts_import_only_files_of_the_page():
    imports = re.findall(r'^import .* from "([^"]+)";$', all_scripts(), re.MULTILINE)
    assert imports and set(imports) <= set(FILES)
    assert len(imports) == len(re.findall(r"\bimport\b", all_scripts()))


def test_every_file_of_the_page_is_served():
    """The licence of the icons belongs to the source code. The page does not need it."""
    names = {path.name for path in PAGE_DIRECTORY.iterdir()}
    assert names - {name for name, _ in FILES.values()} == {"icons-license.txt"}


def test_the_icons_are_exactly_those_that_the_page_uses():
    icons = re.findall(r'<symbol id="icon-([\w-]+)"', page_file("icons.svg"))
    used = set(re.findall(r'href="#icon-([\w-]+)"', page_file("index.html")))
    words = set(re.findall(r'"([\w-]+)"', all_scripts()))
    assert len(icons) == len(set(icons)) and used <= set(icons)
    assert set(icons) <= used | words
    named = set(re.findall(r'icon(?:Name)?: "([\w-]+)"', all_scripts()))
    assert named and named <= set(icons)


def test_every_message_has_an_icon():
    table = re.search(r"MESSAGE_ICONS = \{(.*?)\};", page_file("stage.js"), re.DOTALL)[1]
    chosen = dict(re.findall(r'(\w+): "([\w-]+)"', table))
    assert set(chosen) == {kind.name for kind in MsgType} - {"HELLO"}  # sent before the round
    assert all(f'id="icon-{name}"' in page_file("icons.svg") for name in chosen.values())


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
