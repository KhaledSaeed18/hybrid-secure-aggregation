"""Dropout recovery over TCP, in the scripts and in the demonstration (section 12b).

Time limits are shortened, so no test waits for the real ones.
"""
import contextlib
import os
import secrets
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import numpy as np
import pytest

from secagg import demo, enrol, net, params, results
from secagg.client import Client, ClientState
from secagg.data import default_sample, digit_image
from secagg.encoding import add_mod
from secagg.model import init_weights
from secagg.server import Server
from secagg.trace import traced_round
from secagg.wire import MsgType, pack_id, recv_frame, send_frame

IDS = (1, 2, 3, 4, 5)
SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
RECOVERY = [name for name in demo.SCENARIOS if name.startswith("recovery")]


@pytest.fixture(autouse=True)
def safe_environment(monkeypatch, tmp_path):
    """Child processes must not reach the real key directory or write bytecode."""
    monkeypatch.setenv("SECAGG_HOME", str(tmp_path / "unused-home"))
    monkeypatch.setenv("PYTHONDONTWRITEBYTECODE", "1")


@pytest.fixture
def clients(signing_keys, roster):
    return {i: Client(i, signing_keys[i], roster, default_sample(i), recovery=True) for i in IDS}


class Session:
    """A server and its clients in threads. Every socket is closed at the end."""

    def __init__(self):
        self.listener = net.open_listener()
        self.sockets = [self.listener]
        self.events = []  # (time, text) of the server

    def start(self, function, *args, **options):
        box = {}

        def target():
            try:
                box["value"] = function(*args, **options)
            except BaseException as error:
                box["error"] = error
        box["thread"] = threading.Thread(target=target, daemon=True)
        box["thread"].start()
        return box

    def serve(self, server, rounds=1, timeout=10.0):
        return self.start(net.serve, server, self.listener, rounds, timeout=timeout,
                          on_event=lambda text: self.events.append((time.monotonic(), text)))

    def dial(self):
        sock = net.connect(*self.listener.getsockname())
        self.sockets.append(sock)
        return sock

    def finish(self, box, limit=30):
        box["thread"].join(limit)
        assert not box["thread"].is_alive(), "a thread did not end in time"
        if "error" in box:
            raise box["error"]
        return box["value"]

    def moment(self, start):
        """The time of the first event that begins with a text."""
        return next(at for at, text in self.events if text.startswith(start))


@pytest.fixture
def session():
    session = Session()
    yield session
    for sock in session.sockets:
        with contextlib.suppress(OSError):
            sock.shutdown(socket.SHUT_RDWR)
        sock.close()


def true_sum(clients, ids):
    return add_mod([clients[i].encoded_update for i in ids])


def test_the_time_limits_of_the_design():
    """Section 12b, time limits: 10 s for a step, 30 s for a client that has uploaded."""
    assert params.TIMEOUT_SECONDS == 10.0
    assert params.RECOVERY_WAIT_SECONDS == 30.0


def test_only_the_three_waits_after_the_upload_are_longer(clients, signing_keys, roster):
    """Section 12b, time limits: all other limits are as in section 2."""
    client = clients[1]
    longer = {state for state in ClientState
              if setattr(client, "state", state) is None and client.waits_longer}
    assert longer == {ClientState.WAIT_SURVIVORS, ClientState.WAIT_UNMASK_REQUEST,
                      ClientState.WAIT_RESULT}
    plain = Client(1, signing_keys[1], roster, default_sample(1))
    plain.state = ClientState.WAIT_RESULT
    assert plain.waits_longer is False


@pytest.mark.parametrize("stop_before, in_sum", [
    (MsgType.MASKED_UPDATE, (1, 2, 4, 5)), (MsgType.SURVIVOR_SIG, IDS)],
    ids=["before the upload", "after the upload"])
def test_a_closed_connection_counts_as_missing_at_once(session, clients, stop_before, in_sum):
    """Section 12b: the round does not wait for the time limit, which is a minute here."""
    task = session.serve(Server(init_weights(0), 0.1, recovery=True), timeout=60)
    runs = {i: session.start(net.run_client, client, session.dial(),
                             stop_before=stop_before if i == 3 else None)
            for i, client in clients.items()}
    (report,) = session.finish(task)
    assert report.completed is True and report.survivors == in_sum
    assert np.array_equal(report.raw_sum, true_sum(clients, in_sum))
    assert [session.finish(runs[i]) for i in IDS] == [True, True, False, True, True]


def test_three_closed_connections_abort_the_round(session, clients):
    """Section 12b: fewer than three clients are left."""
    task = session.serve(Server(init_weights(0), 0.1, recovery=True), timeout=60)
    runs = {i: session.start(net.run_client, client, session.dial(),
                             stop_before=MsgType.MASKED_UPDATE if i < 4 else None)
            for i, client in clients.items()}
    (report,) = session.finish(task)
    assert report.completed is False and report.raw_sum is None and report.survivors is None
    assert session.finish(runs[4]) is True and session.finish(runs[5]) is True


def run_silent_client(client, sock, silent_round=0, delay=None):
    """Like net.run_client, but one upload is not sent, or only after a delay."""
    send_frame(sock, MsgType.HELLO, pack_id(client.client_id))
    with contextlib.suppress(Exception):
        while True:
            for msg_type, body in client.handle(*recv_frame(sock, 30)):
                if msg_type == MsgType.MASKED_UPDATE and client.last_round == silent_round:
                    if delay is None:
                        continue
                    time.sleep(delay)
                send_frame(sock, msg_type, body)


def test_a_silent_client_does_not_make_the_others_time_out(session, clients):
    """Section 12b, time limits. The server waits 3 s for the silent client. The normal limit of
    the clients is 1.5 s here, so without their longer wait after the upload they would give up."""
    server = Server(init_weights(0), 0.1, recovery=True)
    task = session.serve(server, rounds=2, timeout=3)
    session.start(run_silent_client, clients[3], session.dial())
    runs = [session.start(net.run_client, clients[i], session.dial(), timeout=1.5,
                          recovery_timeout=15) for i in IDS if i != 3]
    first, second = session.finish(task)
    assert first.completed is True and first.survivors == (1, 2, 4, 5)
    # The silent client was told that round 0 is over, and takes part in round 1.
    assert second.completed is True and second.survivors == IDS
    assert np.array_equal(second.raw_sum, true_sum(clients, IDS))
    for run in runs:
        assert session.finish(run) is True
    for i in (1, 2, 4, 5):
        assert clients[i].completed_rounds == 2 and clients[i].abort_reason is None
    assert clients[3].completed_rounds == 1


def test_the_deadline_of_a_step_is_not_restarted_by_a_message(session, clients):
    """Section 12b, time limits: one deadline for a step and all clients together."""
    task = session.serve(Server(init_weights(0), 0.1, recovery=True), timeout=3)
    session.start(run_silent_client, clients[2], session.dial())
    session.start(run_silent_client, clients[4], session.dial(), delay=2)
    for i in (1, 3, 5):
        session.start(net.run_client, clients[i], session.dial())
    (report,) = session.finish(task)
    assert report.survivors == (1, 3, 4, 5)
    waited = session.moment("sent SURVIVORS") - session.moment("sent FINGERPRINT_LIST to client 5")
    assert 2.5 < waited < 4.5  # a restarted deadline would give 5


# --- the demonstration


@pytest.fixture(scope="module")
def keys(tmp_path_factory):
    home = tmp_path_factory.mktemp("recovery") / "home"
    password = secrets.token_urlsafe(16)
    passwords = dict.fromkeys(IDS, password)
    enrol.create_keys(home, passwords)
    return home, passwords


# name -> (completed, uploads, survivors, sum equals true sum, sum equals target update)
EXPECTED = {
    "recovery": (True, 5, IDS, True, None),
    "recovery-one-missing": (True, 4, (1, 2, 4, 5), True, None),
    "recovery-two-missing": (True, 3, (1, 3, 4), True, None),
    "recovery-three-missing": (False, None, None, None, None),
    "recovery-lost-after-upload": (True, 5, IDS, True, None),
    "recovery-attack-defence-a": (True, 5, IDS, False, False),
    "recovery-attack-defence-b": (False, 0, None, None, None),
    "recovery-difference": (True, 4, (2, 3, 4, 5), True, True),
}


def test_every_recovery_scenario_has_an_expected_result():
    """Interfaces, demo.py additions: the eight names."""
    assert set(RECOVERY) == set(EXPECTED)
    assert all(demo.SCENARIOS[name].recovery is (name in EXPECTED) for name in demo.SCENARIOS)


@pytest.mark.parametrize("name", EXPECTED)
def test_a_recovery_scenario_gives_the_expected_result(keys, name):
    """Section 12b, with six real processes."""
    completed, uploads, survivors, equals_true, equals_target = EXPECTED[name]
    result = demo.run_scenario(name, *keys, timeout=40)
    assert results.as_expected(result)
    assert result.completed is completed
    assert result.uploads == uploads if uploads is not None else result.uploads <= 2
    assert result.survivors == survivors
    assert result.sum_equals_true_sum is equals_true
    assert result.sum_equals_target_update is equals_target
    if name == "recovery-difference":
        assert np.abs(result.reconstructed - digit_image(1)).max() < 1e-4


def test_the_difference_limit_works_for_another_target(keys):
    """Section 12b, limits: the server picks the client that it leaves out."""
    result = demo.run_scenario("recovery-difference", *keys, target_id=4, timeout=40)
    assert result.survivors == (1, 2, 3, 5)
    assert results.as_expected(result, 4) and not results.as_expected(result, 1)


@pytest.mark.parametrize("name", EXPECTED)
def test_the_view_of_a_round_agrees_with_the_processes(name):
    """Interfaces, trace.py: the same scenario in one process."""
    outcome, steps = traced_round(name)
    assert outcome.completed is EXPECTED[name][0]
    assert outcome.survivors == EXPECTED[name][2]
    share_lists = [step for step in steps if step.message == "SHARE_LIST"]
    assert [step.same_bytes for step in share_lists] == [None]  # different by design, no alarm


# --- the scripts


def run_script(name, *args, stdin="", timeout=60):
    done = subprocess.run([sys.executable, SCRIPTS / name, *map(str, args)], input=stdin,
                          capture_output=True, text=True, timeout=timeout)
    return done.returncode, done.stdout + done.stderr


def test_run_demo_reports_the_limit_as_a_limit(keys):
    """Interfaces, run_demo.py: "limit shown" is not a failure."""
    home, passwords = keys
    status, output = run_script(
        "run_demo.py", "--home", home, "--same-password", "--scenario", "recovery-difference",
        "recovery-one-missing", stdin=passwords[1] + "\n")
    assert status == 0, output
    assert "limit shown" in output
    assert "clients 1, 2, 4, 5" in output
    assert passwords[1] not in output


@pytest.mark.parametrize("script, args", [
    ("run_client.py", ["--id", 1, "--port", 1, "--crash", "after-upload"]),
    ("run_server.py", ["--port", 0, "--no-defence-a"]),
    ("run_server.py", ["--port", 0, "--attack", "difference"]),
])
def test_options_that_need_recovery_are_a_usage_error_without_it(script, args):
    """Interfaces, scripts."""
    status, output = run_script(script, *args)
    assert status == 2 and "--recovery" in output


def test_a_crashed_client_without_recovery_ends_the_round(keys):
    """Section 12b: the demonstration switch also shows what happens without the extension."""
    home, passwords = keys
    environment = dict(os.environ)
    server = subprocess.Popen([sys.executable, "-u", SCRIPTS / "run_server.py", "--port", "0"],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                              env=environment)
    children = [server]
    try:
        port = server.stdout.readline().split()[-1]
        for i in IDS:
            extra = ["--crash", "before-upload"] if i == 2 else []
            child = subprocess.Popen(
                [sys.executable, SCRIPTS / "run_client.py", "--id", str(i), "--port", port,
                 "--home", home, *extra], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, text=True)
            children.append(child)
            child.stdin.write(passwords[i] + "\n")
            child.stdin.close()
        output = server.stdout.read()
        assert server.wait(20) == 0
        assert "round 0: aborted" in output and "updates in the sum" not in output
        assert children[2].wait(20) == 0  # a planned crash is not an error of the script
    finally:
        for child in children:
            child.kill()
            child.wait()
        server.stdout.close()
