"""Parties that disagree about the number of clients, and the limits that come with a number.

Design specification, section 2 ("If the parties disagree about the number", "Limit: two runs
with different numbers of clients") and section 12b. The rosters of different sizes here share
the keys of their common ids, as after set-ups that kept the old keys: otherwise every client
would abort at the signatures and the tests would prove nothing.
"""
import itertools
import threading

import numpy as np
import pytest

from secagg import net, recovery as rec, trace
from secagg.attack import reconstruct_input, recover_target_update
from secagg.client import Client, ClientState
from secagg.cohort import Cohort
from secagg.data import default_sample
from secagg.encoding import add_mod
from secagg.kex import ADVERT_BYTES
from secagg.fingerprints import FINGERPRINT_BYTES
from secagg.local import run_round
from secagg.model import init_weights
from secagg.roundmsg import encode, parse
from secagg.server import Server, ServerState
from secagg.shamir import split
from secagg.wire import MsgType

RATE = 0.1
DEFENCES = [(False, False), (True, False), (False, True), (True, True)]


@pytest.fixture(autouse=True)
def shared_keys(monkeypatch, all_signing_keys, outsider_key):
    keys = {0: outsider_key, **all_signing_keys}
    monkeypatch.setattr(trace, "generate_signing_keys", lambda ids: {i: keys[i] for i in ids})


@pytest.fixture
def client_with(all_signing_keys, roster_of):
    """Return a client whose roster holds the clients 1 to n."""
    def make(client_id, n, defence_a=True, defence_b=True, recovery=False):
        return Client(client_id, all_signing_keys[client_id], roster_of(n),
                      default_sample(client_id), defence_a=defence_a, defence_b=defence_b,
                      recovery=recovery)
    return make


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


def finish(task, limit=30):
    thread, outcome = task
    thread.join(limit)
    assert not thread.is_alive(), "a thread did not end in time"
    if "error" in outcome:
        raise outcome["error"]
    return outcome["value"]


def no_waiting(server):
    """Make the test fail if somebody had to wait for a time limit."""
    def waited():
        raise AssertionError("somebody waited after the round had begun")
    server.on_timeout = waited
    return server


def hidden(uploads, clients):
    """True if the masked uploads do not add up to the encoded updates of their senders."""
    if not uploads:
        return True
    total = add_mod(list(uploads.values()))
    return not np.array_equal(total, add_mod([clients[i].encoded_update for i in uploads]))


# --- one client, or the server, has another number


@pytest.mark.parametrize("defence_a, defence_b", DEFENCES)
@pytest.mark.parametrize("other", [4, 6, 7])
def test_a_client_with_another_number_aborts_at_the_key_list(client_with, defence_a, defence_b,
                                                             other):
    """Section 2: the key list is the first message whose length depends on n."""
    odd = 3
    clients = {i: client_with(i, other if i == odd else 5, defence_a, defence_b)
               for i in range(1, 6)}
    server = no_waiting(Server(init_weights(0), RATE, expect_fingerprints=defence_b,
                               expect_defence_a=defence_a))
    outcome = run_round(server, clients, 1)
    assert not outcome.completed and outcome.server_aborted
    assert odd in outcome.aborted_clients and odd not in outcome.uploads
    assert "key list has the wrong length" in clients[odd].abort_reason
    if defence_b:
        assert outcome.uploads == {}
    assert hidden(outcome.uploads, clients)  # an upload that arrived stays masked
    assert all(c.state is ClientState.IDLE for c in clients.values())


def test_with_recovery_a_client_with_another_number_stops_everybody_before_the_upload(
    client_with,
):
    """DS-24: with recovery nobody uploads before every share entry has opened."""
    clients = {i: client_with(i, 6 if i == 2 else 5, False, False, recovery=True)
               for i in range(1, 6)}
    server = Server(init_weights(0), RATE, expect_fingerprints=False, expect_defence_a=False,
                    recovery=True)
    outcome = run_round(server, clients, 1)
    assert not outcome.completed and outcome.uploads == {}
    assert all(c.state is ClientState.IDLE for c in clients.values())


@pytest.mark.parametrize("server_n", [4, 6])
def test_a_server_with_another_number_gets_no_upload(client_with, server_n):
    """The server expects fewer, or more; every client that notices aborts."""
    if server_n == 4:
        clients = {i: client_with(i, 5) for i in range(1, 5)}
        noticing = set(clients)
    else:
        clients = {i: client_with(i, 6 if i == 6 else 5) for i in range(1, 7)}
        noticing = set(range(1, 6))
    server = no_waiting(Server(init_weights(0), RATE, cohort=Cohort(server_n)))
    outcome = run_round(server, clients, 1)
    assert not outcome.completed and outcome.uploads == {}
    assert noticing <= outcome.aborted_clients
    for client_id in noticing:
        assert "key list has the wrong length" in clients[client_id].abort_reason
    assert server.state is ServerState.IDLE


# --- over sockets


def test_a_client_that_the_server_does_not_expect_is_turned_away(client_with, roster_of):
    """Section 2: the others run an ordinary round of their own; the extra one gets nothing."""
    listener = net.open_listener(port=0)
    port = listener.getsockname()[1]
    events = []
    server = Server(init_weights(0), RATE, cohort=Cohort(4))
    server_task = start(net.serve, server, listener, 1, on_event=events.append)
    extra = client_with(5, 5)
    extra_task = start(net.run_client, extra, net.connect("127.0.0.1", port, timeout=5),
                       timeout=10)
    assert finish(extra_task, 15) is True  # closed while idle
    assert extra.last_round < 0  # run_client.py turns this into status 1
    clients = {i: client_with(i, 4) for i in range(1, 5)}
    tasks = [start(net.run_client, c, net.connect("127.0.0.1", port, timeout=5), timeout=10)
             for c in clients.values()]
    reports = finish(server_task)
    for task in tasks:
        assert finish(task, 10) is True
    listener.close()
    assert reports[0].completed
    assert np.array_equal(reports[0].raw_sum,
                          add_mod([c.encoded_update for c in clients.values()]))
    assert events[0] == "waiting for 4 clients"
    assert "connection refused: client 5 is not one of the 4 clients" in events


# --- a malicious server gives each client a list of the length it expects


def split_entries(body, size):
    return [body[k:k + size] for k in range(0, len(body), size)]


class ListPerRoster:
    """The tamper function of such a server: lists and round messages cut to each roster."""

    def __init__(self, sizes):
        self.sizes = sizes  # client id -> the number in its roster

    def __call__(self, client_id, msg_type, body):
        k = self.sizes[client_id]
        if msg_type == MsgType.KEY_LIST:
            return b"".join(split_entries(body, ADVERT_BYTES)[:k])
        if msg_type == MsgType.FINGERPRINT_LIST:
            return b"".join(split_entries(body, FINGERPRINT_BYTES)[:k])
        if msg_type == MsgType.ROUND_MSG:
            # The same model, encoded for the number that this client expects.
            return encode(parse(body, 1, Cohort(7)), Cohort(k))
        return body


def readable(subset, uploads, clients):
    total = add_mod([uploads[i] for i in subset])
    return np.array_equal(total, add_mod([clients[i].encoded_update for i in subset]))


def complete_groups(sizes):
    """The sets that the design allows: all of 1 to k, and every one of them has roster k."""
    return {tuple(range(1, k + 1)) for k in set(sizes.values())
            if all(sizes.get(i) == k for i in range(1, k + 1))}


CONFIGURATIONS = [
    (7, 7, 7, 7, 7, 7, 7),
    (4, 4, 4, 4, 7, 7, 7),
    (3, 3, 3, 5, 5, 7, 7),
    (5, 5, 5, 5, 5, 6, 7),
    (6, 6, 6, 6, 6, 6, 7),
    (5, 5, 3, 5, 5, 7, 7),
    (4, 4, 4, 4, 6, 6, 7),
    (3, 3, 3, 4, 5, 6, 7),
]


@pytest.mark.parametrize("defence_a, defence_b", DEFENCES)
@pytest.mark.parametrize("configuration", CONFIGURATIONS, ids=lambda c: "".join(map(str, c)))
def test_only_a_complete_group_with_one_roster_gives_a_readable_sum(
    client_with, configuration, defence_a, defence_b
):
    """Section 2: no subset of the uploads is readable unless it is such a group."""
    sizes = dict(zip(range(1, 8), configuration))
    clients = {i: client_with(i, sizes[i], defence_a, defence_b) for i in sizes}
    server = Server(init_weights(0), RATE, cohort=Cohort(7), expect_fingerprints=defence_b,
                    expect_defence_a=defence_a)
    outcome = run_round(server, clients, 1, tamper=ListPerRoster(sizes))
    uploads = outcome.uploads
    allowed = complete_groups(sizes)
    found = {subset for size in range(1, len(uploads) + 1)
             for subset in itertools.combinations(sorted(uploads), size)
             if readable(subset, uploads, clients)}
    assert found <= allowed
    for group in allowed:
        assert len(group) >= 3
        if set(group) <= set(uploads):
            assert group in found
    if defence_b:
        # A client goes on only if all clients of its roster hold its T.
        assert set(uploads) == set().union(*map(set, allowed))
    else:
        assert set(uploads) == set(sizes)  # nothing stops them


# --- the limit of two runs with different numbers


def honest_sum(n):
    return trace.play_scenario_with(Cohort(n), "honest").outcome.raw_sum


def test_two_runs_with_five_and_four_clients_give_the_update_of_client_5():
    """Section 2: a limit, not a guarantee. The seed and the samples are fixed."""
    difference = honest_sum(5) - honest_sum(4)
    playback = trace.play_scenario_with(Cohort(5), "honest")
    assert np.array_equal(difference, playback.updates[0][5])
    rebuilt = reconstruct_input(recover_target_update(difference), RATE)
    assert np.abs(rebuilt - default_sample(5)[0]).max() < 1e-4


def test_two_runs_with_seven_and_five_clients_give_the_sum_of_two_updates():
    difference = honest_sum(7) - honest_sum(5)
    updates = trace.play_scenario_with(Cohort(7), "honest").updates[0]
    assert np.array_equal(difference, add_mod([updates[6], updates[7]]))
    assert not np.array_equal(difference, updates[6])


def test_runs_with_every_number_give_the_updates_of_clients_4_to_7_one_by_one():
    sums = {n: honest_sum(n) for n in range(3, 8)}
    updates = trace.play_scenario_with(Cohort(7), "honest").updates[0]
    for n in range(4, 8):
        assert np.array_equal(sums[n] - sums[n - 1], updates[n])


# --- the limit of a seed share among exactly t (section 12b, DS-22)


@pytest.mark.parametrize("ids, coefficient", [((1, 2, 3), 3), ((1, 2, 3, 4), 4)])
def test_a_small_error_in_a_seed_share_among_exactly_t_is_not_noticed(ids, coefficient):
    """The Lagrange coefficient of share 1 at 0 is a whole number here: 3 for t = 3, 4 for 4.

    One more in that share gives a seed larger by exactly that number, still below 2^256.
    """
    cohort = Cohort(3 if len(ids) == 3 else 6)
    assert cohort.threshold == len(ids)
    seed = 12345 << 100
    shares = split(seed, cohort)
    changed = {i: shares[i] for i in ids}
    one_more = int.from_bytes(changed[1], "big") + 1
    changed[1] = one_more.to_bytes(384, "big")
    rebuilt = rec.rebuild_seed(changed, cohort)
    assert int.from_bytes(rebuilt, "big") == seed + coefficient
