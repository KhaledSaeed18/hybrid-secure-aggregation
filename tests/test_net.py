"""The state machines over TCP: net.py (design specification, sections 4 and 6).

Everything runs on 127.0.0.1. The server and each client run in their own thread.
"""
import contextlib
import errno
import random
import select
import socket
import threading
import time

import numpy as np
import pytest

from secagg import net, wire
from secagg.attack import ATTACKED_POSITIONS, MaliciousServer
from secagg.client import Client, ClientState
from secagg.data import default_sample
from secagg.encoding import add_mod
from secagg.kex import make_advert, new_dh_key
from secagg.model import init_weights
from secagg.server import Server
from secagg.wire import MsgType, pack_id, pack_round

IDS = (1, 2, 3, 4, 5)
LEARNING_RATE = 0.1
ROUND_LIMIT = 30  # seconds a thread may take before the test fails


# --- helpers


@pytest.fixture
def sockets():
    """Every socket of a test goes in here and is closed afterwards, which ends the threads."""
    opened = []
    yield opened
    for sock in reversed(opened):
        with contextlib.suppress(OSError):
            sock.shutdown(socket.SHUT_RDWR)
        sock.close()


@pytest.fixture
def make_clients(signing_keys, roster):
    """Build new clients with the given ids and defence switches."""

    def build(ids=IDS, defence_a=True, defence_b=True):
        return {
            i: Client(i, signing_keys[i], roster, default_sample(i),
                      defence_a=defence_a, defence_b=defence_b)
            for i in ids
        }

    return build


def start(function, *args, **kwargs):
    """Run a function in a thread and keep what it returns or raises."""
    outcome = {}

    def target():
        try:
            outcome["value"] = function(*args, **kwargs)
        except BaseException as error:
            outcome["error"] = error

    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    return thread, outcome


def finish(task, limit=ROUND_LIMIT):
    """Wait for a thread, fail if it is still alive, and return its value."""
    thread, outcome = task
    thread.join(limit)
    assert not thread.is_alive(), "a thread did not end in time"
    if "error" in outcome:
        raise outcome["error"]
    return outcome["value"]


def open_server(sockets):
    """Return (listener, port)."""
    listener = net.open_listener(port=0)
    sockets.append(listener)
    return listener, listener.getsockname()[1]


def dial(port, sockets):
    """Connect to the listener."""
    sock = net.connect("127.0.0.1", port, timeout=5)
    sockets.append(sock)
    return sock


def start_clients(clients, port, sockets, timeout=10, on_event=None):
    """Connect every client and run it in a thread."""
    return [
        start(net.run_client, client, dial(port, sockets), timeout=timeout, on_event=on_event)
        for client in clients.values()
    ]


def play(server, clients, sockets, rounds=1, **options):
    """Run a whole session with the given clients and return what serve returned."""
    listener, port = open_server(sockets)
    server_task = start(net.serve, server, listener, rounds, **options)
    client_tasks = start_clients(clients, port, sockets)
    outcomes = finish(server_task)
    for task in client_tasks:
        finish(task, 10)
    return outcomes


def honest_server(cls=Server, defence_b=True):
    return cls(init_weights(0), LEARNING_RATE, expect_fingerprints=defence_b)


def attack_server(defence_b):
    return MaliciousServer(init_weights(0), LEARNING_RATE, 1, expect_fingerprints=defence_b)


def is_closed_by_peer(sock):
    """True if the other side closes the connection within a few seconds."""
    sock.settimeout(5)
    try:
        return sock.recv(1) == b""
    except ConnectionError:
        return True
    except TimeoutError:
        return False


# --- listener


def test_open_listener_picks_a_free_port_that_connect_reaches(sockets):
    """Design section 1: TCP on 127.0.0.1."""
    listener, port = open_server(sockets)
    assert listener.getsockname()[0] == "127.0.0.1"
    assert port > 0
    client_side = dial(port, sockets)
    listener.settimeout(5)
    server_side, _ = listener.accept()
    sockets.append(server_side)
    wire.send_frame(client_side, MsgType.HELLO, pack_id(1))
    assert wire.recv_frame(server_side, 5) == (MsgType.HELLO, pack_id(1))


# --- honest rounds


@pytest.fixture
def honest_round(make_clients, sockets):
    """One honest round over sockets: (server, clients, outcomes)."""
    server = honest_server()
    clients = make_clients()
    return server, clients, play(server, clients, sockets)


def test_an_honest_round_completes(honest_round):
    """Design section 6: one entry, with a sum and the five masked updates."""
    _, _, outcomes = honest_round
    assert len(outcomes) == 1
    assert outcomes[0].round_no == 0
    assert outcomes[0].completed is True
    assert set(outcomes[0].received_updates) == set(IDS)


def test_an_honest_round_gives_the_exact_sum_of_the_encoded_updates(honest_round):
    """Design section 11, honest: exact integer equality."""
    _, clients, outcomes = honest_round
    true_sum = add_mod([clients[i].encoded_update for i in IDS])
    assert np.array_equal(outcomes[0].raw_sum, true_sum)


def test_every_client_gets_the_result_of_an_honest_round(honest_round):
    """Design section 6, step 5: every client decodes the sum."""
    _, clients, _ = honest_round
    for client in clients.values():
        assert client.result is not None
        assert client.completed_rounds == 1
        assert client.state is ClientState.IDLE


def test_three_rounds_in_one_session_all_complete_and_change_the_weights(make_clients, sockets):
    """Design section 6: rounds 0, 1, 2 follow each other and each result is applied."""
    snapshots = []

    class RecordingServer(Server):
        def apply_result(self):
            super().apply_result()
            snapshots.append([array.copy() for array in self.weights])

    server = honest_server(RecordingServer)
    clients = make_clients()
    outcomes = play(server, clients, sockets, rounds=3)

    assert [outcome.round_no for outcome in outcomes] == [0, 1, 2]
    assert all(outcome.completed for outcome in outcomes)
    assert all(client.completed_rounds == 3 for client in clients.values())
    assert len(snapshots) == 3
    history = [list(init_weights(0))] + snapshots
    for before, after in zip(history, history[1:]):
        assert not np.array_equal(before[0], after[0])


def test_the_weights_stay_when_results_are_not_applied(make_clients, sockets):
    """Interface: apply_results=False leaves the server model as it was."""
    server = honest_server()
    outcomes = play(server, make_clients(), sockets, apply_results=False)
    assert outcomes[0].completed is True
    for before, after in zip(init_weights(0), server.weights):
        assert np.array_equal(before, after)


def test_the_round_numbers_start_at_first_round(make_clients, sockets):
    """DS-8: the session can begin at a later round number."""
    clients = make_clients()
    outcomes = play(honest_server(), clients, sockets, rounds=2, first_round=7)
    assert [outcome.round_no for outcome in outcomes] == [7, 8]
    assert all(client.last_round == 8 for client in clients.values())


def test_a_round_after_an_aborted_round_completes(make_clients, sockets):
    """Interface: frames of an aborted round are discarded before the next one."""

    class BrokenFirstRound(Server):
        def round_message_for(self, client_id):
            if self.round_no == 0:
                return b"broken"
            return super().round_message_for(client_id)

    clients = make_clients()
    outcomes = play(honest_server(BrokenFirstRound), clients, sockets, rounds=2)
    assert [outcome.completed for outcome in outcomes] == [False, True]
    assert all(client.completed_rounds == 1 for client in clients.values())


# --- the attack over sockets (design section 11)


def test_suppression_with_no_defence_reveals_the_targets_update(make_clients, sockets):
    """Table row "suppression, off, off"."""
    clients = make_clients(defence_a=False, defence_b=False)
    outcome = play(attack_server(False), clients, sockets)[0]
    assert outcome.completed is True
    assert np.array_equal(outcome.raw_sum[ATTACKED_POSITIONS],
                          clients[1].encoded_update[ATTACKED_POSITIONS])


def test_defence_b_stops_the_attack_before_any_upload(make_clients, sockets):
    """Table row "suppression, off, on"."""
    clients = make_clients(defence_a=False, defence_b=True)
    outcome = play(attack_server(True), clients, sockets)[0]
    assert outcome.completed is False
    assert outcome.raw_sum is None
    assert outcome.received_updates == {}
    assert outcome.abort_reason
    assert not any(client.uploaded for client in clients.values())


def test_defence_a_alone_completes_but_the_sum_is_wrong(make_clients, sockets):
    """Table row "suppression, on, off"."""
    clients = make_clients(defence_a=True, defence_b=False)
    outcome = play(attack_server(False), clients, sockets)[0]
    assert outcome.completed is True
    true_sum = add_mod([clients[i].encoded_update for i in IDS])
    assert not np.array_equal(outcome.raw_sum, true_sum)
    assert not np.array_equal(outcome.raw_sum[ATTACKED_POSITIONS],
                              clients[1].encoded_update[ATTACKED_POSITIONS])


# --- connections that misbehave before the first round


def test_a_silent_connection_does_not_stop_five_clients(make_clients, sockets):
    """Interface: only clients that sent HELLO count."""
    listener, port = open_server(sockets)
    server_task = start(net.serve, honest_server(), listener, 1, timeout=2)
    dial(port, sockets)  # never says anything
    client_tasks = start_clients(make_clients(), port, sockets)
    outcomes = finish(server_task)
    for task in client_tasks:
        finish(task, 10)
    assert outcomes[0].completed is True


@pytest.mark.parametrize(
    "first_bytes",
    [
        b"\xff" * 32,
        wire.pack_frame(MsgType.ROUND_START, pack_round(0)),
        wire.pack_frame(MsgType.HELLO, pack_id(9)),
        wire.pack_frame(MsgType.HELLO, b""),
    ],
    ids=["garbage", "not_hello", "unknown_id", "empty_hello"],
)
def test_a_connection_without_a_valid_hello_is_closed_and_ignored(
    make_clients, sockets, first_bytes
):
    """Interface: a first frame that is not a valid HELLO does not count."""
    listener, port = open_server(sockets)
    server_task = start(net.serve, honest_server(), listener, 1, timeout=5)
    bad = dial(port, sockets)
    bad.sendall(first_bytes)
    client_tasks = start_clients(make_clients(), port, sockets)
    assert is_closed_by_peer(bad)
    outcomes = finish(server_task)
    for task in client_tasks:
        finish(task, 10)
    assert outcomes[0].completed is True


def test_a_second_connection_with_the_same_id_is_closed_and_ignored(make_clients, sockets):
    """Interface: a connection that repeats an id does not replace the first one."""
    listener, port = open_server(sockets)
    server_task = start(net.serve, honest_server(), listener, 1, timeout=5)
    clients = make_clients()
    client_tasks = start_clients({1: clients[1]}, port, sockets)

    repeat = dial(port, sockets)
    wire.send_frame(repeat, MsgType.HELLO, pack_id(1))
    assert is_closed_by_peer(repeat)

    client_tasks += start_clients({i: clients[i] for i in (2, 3, 4, 5)}, port, sockets)
    outcomes = finish(server_task)
    for task in client_tasks:
        finish(task, 10)
    assert outcomes[0].completed is True
    assert clients[1].completed_rounds == 1


def test_a_client_that_leaves_before_the_first_round_loses_its_place(make_clients, sockets):
    """Interface, net.serve: the same id can connect again."""
    listener, port = open_server(sockets)
    server_task = start(net.serve, honest_server(), listener, 1, timeout=5)
    leaver = dial(port, sockets)
    wire.send_frame(leaver, MsgType.HELLO, pack_id(3))
    time.sleep(0.3)  # let the server read the HELLO
    leaver.close()
    time.sleep(0.3)  # let the server notice that the connection has gone

    clients = make_clients()
    client_tasks = start_clients(clients, port, sockets)
    outcomes = finish(server_task)
    for task in client_tasks:
        finish(task, 10)
    assert outcomes[0].completed is True
    assert clients[3].completed_rounds == 1


def closed_among(socks, wait):
    """The sockets that the other side has closed. The server never sends to a silent one."""
    return select.select(socks, [], [], wait)[0]


def test_only_32_connections_without_hello_are_kept(make_clients, sockets):
    """Interface, net.serve: a further one is closed at once."""
    listener, port = open_server(sockets)
    server_task = start(net.serve, honest_server(), listener, 1, timeout=5)
    silent = [dial(port, sockets) for _ in range(40)]
    deadline = time.monotonic() + 5
    while len(closed_among(silent, 0.1)) < 8 and time.monotonic() < deadline:
        time.sleep(0.05)
    time.sleep(0.3)  # no more than these may follow
    assert len(closed_among(silent, 0)) == 8

    # End the session, so that serve returns.
    for sock in silent:
        sock.close()
    time.sleep(0.5)
    client_tasks = start_clients(make_clients(), port, sockets)
    finish(server_task)
    for task in client_tasks:
        finish(task, 10)


def test_five_clients_run_a_round_after_forty_silent_connections_have_gone(make_clients, sockets):
    """Interface, net.serve: silent connections never make serve raise or use up places."""
    listener, port = open_server(sockets)
    server_task = start(net.serve, honest_server(), listener, 1, timeout=5)
    silent = [dial(port, sockets) for _ in range(40)]
    time.sleep(0.5)  # let the server accept them all
    for sock in silent:
        sock.close()
    time.sleep(0.5)  # let the server notice that they have gone
    client_tasks = start_clients(make_clients(), port, sockets)
    outcomes = finish(server_task)
    for task in client_tasks:
        finish(task, 10)
    assert outcomes[0].completed is True


def test_a_failing_accept_does_not_keep_the_processor_busy(make_clients, sockets, monkeypatch):
    """With no file descriptor left, the connection stays in the queue and accept fails again."""
    failures = 0
    real_accept = net._accept

    class FullListener:
        def accept(self):
            raise OSError(errno.EMFILE, "Too many open files")

    def failing_accept(listener):
        nonlocal failures
        if time.monotonic() < until:
            failures += 1
            return real_accept(FullListener())
        return real_accept(listener)

    until = time.monotonic() + 1
    monkeypatch.setattr(net, "_accept", failing_accept)
    outcomes = play(honest_server(), make_clients(), sockets)
    assert 1 <= failures <= 50
    assert outcomes[0].completed is True


# --- a client that fails during a round


def leave_after_advert(sock, key):
    """Client 5: say HELLO, answer ROUND_START with a signed advert, then hang up."""
    wire.send_frame(sock, MsgType.HELLO, pack_id(5))
    msg_type, body = wire.recv_frame(sock, 10)
    assert msg_type == MsgType.ROUND_START
    advert = make_advert(int.from_bytes(body, "big"), 5, new_dh_key(), key)
    wire.send_frame(sock, MsgType.KEY_ADVERT, advert)
    sock.close()


def send_broken_frame(sock, key):
    """Client 5: answer ROUND_START with a frame whose length is far too large."""
    wire.send_frame(sock, MsgType.HELLO, pack_id(5))
    wire.recv_frame(sock, 10)
    sock.sendall(b"\xff" * 16)


def stay_silent(sock, key):
    """Client 5: say HELLO and never answer anything."""
    wire.send_frame(sock, MsgType.HELLO, pack_id(5))


def play_with_bad_client_5(behaviour, make_clients, signing_keys, sockets, rounds=1,
                           timeout=2):
    """Four real clients and one scripted client. Returns (clients, outcomes)."""
    listener, port = open_server(sockets)
    server_task = start(net.serve, honest_server(), listener, rounds, timeout=timeout)
    clients = make_clients(ids=(1, 2, 3, 4))
    client_tasks = start_clients(clients, port, sockets)
    bad_task = start(behaviour, dial(port, sockets), signing_keys[5])
    finish(bad_task, 15)
    outcomes = finish(server_task)
    for task in client_tasks:
        finish(task, 10)
    return clients, outcomes


@pytest.mark.parametrize("behaviour", [leave_after_advert, send_broken_frame],
                         ids=["closes", "broken_frame"])
def test_a_client_that_breaks_off_makes_the_round_abort(
    make_clients, signing_keys, sockets, behaviour
):
    """Design section 2: dropouts are not handled, the round stops and serve returns."""
    clients, outcomes = play_with_bad_client_5(behaviour, make_clients, signing_keys, sockets)
    assert len(outcomes) == 1
    assert outcomes[0].completed is False
    assert outcomes[0].raw_sum is None
    assert outcomes[0].received_updates == {}
    assert outcomes[0].abort_reason
    for client in clients.values():
        assert client.state is ClientState.IDLE
        assert client.uploaded is False


def test_rounds_after_a_client_has_gone_are_listed_as_aborted(
    make_clients, signing_keys, sockets
):
    """Interface: one entry per round, also when a client is gone for good."""
    _, outcomes = play_with_bad_client_5(
        leave_after_advert, make_clients, signing_keys, sockets, rounds=2
    )
    assert [outcome.completed for outcome in outcomes] == [False, False]


def test_a_silent_client_makes_the_server_time_out(make_clients, signing_keys, sockets):
    """Design section 2, timeout: a missing message stops the round."""
    clients, outcomes = play_with_bad_client_5(
        stay_silent, make_clients, signing_keys, sockets, timeout=0.5
    )
    assert outcomes[0].completed is False
    assert outcomes[0].abort_reason
    assert all(client.state is ClientState.IDLE for client in clients.values())


@pytest.mark.parametrize("recovery", [False, True])
def test_late_frames_without_end_do_not_hold_up_a_round(sockets, recovery):
    """Design section 2: one deadline for a step, which no message restarts."""
    server = Server(init_weights(0), LEARNING_RATE, recovery=recovery)
    listener, port = open_server(sockets)
    server_task = start(net.serve, server, listener, 1, first_round=1, timeout=0.5)
    for i in (2, 3, 4, 5):
        wire.send_frame(dial(port, sockets), MsgType.HELLO, pack_id(i))
    sock = dial(port, sockets)
    wire.send_frame(sock, MsgType.HELLO, pack_id(1))

    def send_late_frames():
        """An ABORT of round 0, again and again. The state machine ignores each one."""
        with contextlib.suppress(wire.ProtocolError):
            while True:
                wire.send_frame(sock, MsgType.ABORT, pack_round(0) + pack_id(1))

    start(send_late_frames)
    (outcome,) = finish(server_task, 5)
    assert outcome.completed is False and outcome.abort_reason == "timeout"


# --- run_client against a fake server


def against_fake_server(client, sockets, **options):
    """Start run_client and return (server side of the connection, client task)."""
    listener, port = open_server(sockets)
    client_side = dial(port, sockets)
    listener.settimeout(5)
    server_side, _ = listener.accept()
    sockets.append(server_side)
    task = start(net.run_client, client, client_side, **options)
    return server_side, task


@pytest.fixture
def client(make_clients):
    """Client 2."""
    return make_clients(ids=(2,))[2]


def test_run_client_says_hello_with_its_id_first(client, sockets):
    """Design section 4: HELLO holds the client id."""
    server, task = against_fake_server(client, sockets)
    assert wire.recv_frame(server, 5) == (MsgType.HELLO, pack_id(2))
    server.close()
    finish(task, 5)


def test_run_client_returns_when_the_server_closes_while_it_is_idle(client, sockets):
    """Interface, net.py: True when the server closes while idle, with no round at all."""
    server, task = against_fake_server(client, sockets)
    wire.recv_frame(server, 5)
    server.close()
    assert finish(task, 5) is True
    assert client.state is ClientState.IDLE
    assert client.completed_rounds == 0
    assert client.abort_reason is None


def test_a_client_waits_for_a_round_longer_than_the_timeout(client, sockets):
    """Design section 2: a client waits without limit for a round to begin."""
    server, task = against_fake_server(client, sockets, timeout=0.5)
    wire.recv_frame(server, 5)
    task[0].join(1.5)
    assert task[0].is_alive()
    wire.send_frame(server, MsgType.ROUND_START, pack_round(0))
    assert wire.recv_frame(server, 5)[0] == MsgType.KEY_ADVERT
    server.close()
    finish(task, 5)


def test_a_server_that_goes_silent_makes_the_client_abort(client, sockets):
    """Design section 6: a timeout aborts the round and nothing is uploaded."""
    server, task = against_fake_server(client, sockets, timeout=0.5)
    wire.recv_frame(server, 5)
    wire.send_frame(server, MsgType.ROUND_START, pack_round(0))
    assert wire.recv_frame(server, 5)[0] == MsgType.KEY_ADVERT
    # No key list follows. The abort must arrive well before the default of 10 s.
    assert wire.recv_frame(server, 3) == (MsgType.ABORT, pack_round(0) + pack_id(2))
    server.close()
    finish(task, 5)
    assert client.state is ClientState.IDLE
    assert client.uploaded is False
    assert client.abort_reason


def test_a_connection_lost_during_a_round_makes_the_client_abort(client, sockets):
    """Interface: the client aborts the round and run_client returns."""
    server, task = against_fake_server(client, sockets, timeout=5)
    wire.recv_frame(server, 5)
    wire.send_frame(server, MsgType.ROUND_START, pack_round(0))
    wire.recv_frame(server, 5)
    server.close()
    finish(task, 4)
    assert client.state is ClientState.IDLE
    assert client.uploaded is False
    assert client.abort_reason


def test_run_client_returns_true_when_the_server_closes_after_a_completed_round(
    make_clients, sockets
):
    """Interface, net.py: the normal end of a session."""
    listener, port = open_server(sockets)
    server_task = start(net.serve, honest_server(), listener, 1)
    client_tasks = start_clients(make_clients(), port, sockets)
    assert finish(server_task)[0].completed is True
    assert [finish(task, 10) for task in client_tasks] == [True] * 5


def test_run_client_returns_false_when_the_connection_breaks_during_a_round(client, sockets):
    """Interface, net.py: False for a connection lost in the middle of a round."""
    server, task = against_fake_server(client, sockets, timeout=5)
    wire.recv_frame(server, 5)
    wire.send_frame(server, MsgType.ROUND_START, pack_round(0))
    wire.recv_frame(server, 5)
    server.close()
    assert finish(task, 4) is False


@pytest.mark.parametrize("in_round", [False, True], ids=["idle", "in_round"])
def test_random_bytes_from_the_server_do_not_make_run_client_raise(client, sockets, in_round):
    """Interface: run_client never raises because of what the server sends."""
    server, task = against_fake_server(client, sockets, timeout=1)
    wire.recv_frame(server, 5)
    if in_round:
        wire.send_frame(server, MsgType.ROUND_START, pack_round(0))
        wire.recv_frame(server, 5)
    # The first four bytes are a length far above the maximum frame size.
    server.sendall(b"\xff" * 4 + random.Random(1).randbytes(60))
    server.shutdown(socket.SHUT_WR)
    finish(task, 5)
    assert client.state is ClientState.IDLE
    assert client.uploaded is False


# --- the event lines


@pytest.fixture
def event_lines(make_clients, sockets):
    """The lines that serve and the five clients emit during one honest round."""
    server_lines, client_lines = [], []
    listener, port = open_server(sockets)
    server_task = start(net.serve, honest_server(), listener, 1, on_event=server_lines.append)
    client_tasks = start_clients(make_clients(), port, sockets, on_event=client_lines.append)
    finish(server_task)
    for task in client_tasks:
        finish(task, 10)
    return server_lines, client_lines


def test_events_are_short_single_lines_of_text(event_lines):
    """Interface: on_event gets one short line at each step."""
    server_lines, client_lines = event_lines
    assert server_lines and client_lines
    for line in server_lines + client_lines:
        assert isinstance(line, str)
        assert "\n" not in line
        assert len(line) < 300


def test_events_hold_no_private_key(event_lines, signing_keys):
    """Interface: no key material. net is never given a password, so none can appear."""
    text = "\n".join(event_lines[0] + event_lines[1])
    assert "PRIVATE KEY" not in text
    for key in signing_keys.values():
        d = key.private_numbers().d
        assert str(d)[:32] not in text
        assert format(d, "x")[:32] not in text


def test_a_connection_that_never_says_hello_is_closed_after_the_timeout(make_clients, sockets):
    """Interface, net.serve: no HELLO within `timeout` seconds closes the connection."""
    listener, port = open_server(sockets)
    server_task = start(net.serve, honest_server(), listener, 1, timeout=1)
    silent = dial(port, sockets)
    assert is_closed_by_peer(silent)

    # End the session, so that serve returns.
    client_tasks = start_clients(make_clients(), port, sockets)
    outcomes = finish(server_task)
    for task in client_tasks:
        finish(task, 10)
    assert outcomes[0].completed is True
