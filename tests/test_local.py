"""Checks the in-process round runner (interfaces, local.py; design rule DS-11)."""
from collections import Counter

import numpy as np
import pytest

from secagg.client import Client, ClientState
from secagg.data import default_sample
from secagg.encoding import add_mod
from secagg.local import run_round
from secagg.model import init_weights
from secagg.server import Server, ServerState
from secagg.wire import MsgType

D = 25_450
IDS = (1, 2, 3, 4, 5)
NAMES = {client_id: f"client{client_id}" for client_id in IDS}
UPDATE_BYTES = 9 + 4 * D

# The messages of one client in one honest round, in order, with their body lengths.
HONEST_STEPS = [
    ("server", MsgType.ROUND_START, 8),
    ("client", MsgType.KEY_ADVERT, 777),
    ("server", MsgType.KEY_LIST, 5 * 777),
    ("server", MsgType.ROUND_MSG, 203_656),
    ("client", MsgType.FINGERPRINT, 457),
    ("server", MsgType.FINGERPRINT_LIST, 5 * 457),
    ("client", MsgType.MASKED_UPDATE, UPDATE_BYTES),
    ("server", MsgType.RESULT, 8 + 4 * D),
]


def make_parties(signing_keys, roster, *, defence_b=True):
    server = Server(init_weights(3), 0.1, expect_fingerprints=defence_b)
    clients = {
        i: Client(i, signing_keys[i], roster, default_sample(i), defence_b=defence_b)
        for i in IDS
    }
    return server, clients


def steps_of(transcript, client_id):
    """The transcript entries of one client as (sending side, type, length)."""
    name = NAMES[client_id]
    steps = []
    for sender, receiver, msg_type, length in transcript:
        if sender == "server" and receiver == name:
            steps.append(("server", msg_type, length))
        elif sender == name and receiver == "server":
            steps.append(("client", msg_type, length))
    return steps


@pytest.fixture(scope="module")
def honest(signing_keys, roster):
    """One honest round that several tests read; none of them changes it."""
    server, clients = make_parties(signing_keys, roster)
    seen_by_tamper = []

    def watch(client_id, msg_type, body):
        seen_by_tamper.append((NAMES[client_id], msg_type, len(body)))
        return body

    outcome = run_round(server, clients, 1, tamper=watch)
    return server, clients, outcome, seen_by_tamper


@pytest.mark.parametrize("ids", [(1, 2, 3, 4, 5, 6), (0, 1, 2)])
def test_a_round_takes_only_ids_of_the_servers_clients(signing_keys, roster, ids):
    """local.py: clients holds ids of the server's cohort, or some of them."""
    server, clients = make_parties(signing_keys, roster)
    wrong = {i: clients.get(i, clients[1]) for i in ids}
    with pytest.raises(ValueError):
        run_round(server, wrong, 1)


def test_an_honest_round_completes_without_any_abort(honest):
    """local.py: completed, no aborted client, server not aborted."""
    _, clients, outcome, _ = honest
    assert outcome.completed is True
    assert outcome.aborted_clients == set()
    assert outcome.server_aborted is False
    for client in clients.values():
        assert client.completed_rounds == 1
        assert client.state == ClientState.IDLE


def test_the_outcome_holds_the_sum_and_the_uploads_of_the_server(honest):
    """local.py: raw_sum and uploads are what the server has."""
    server, _, outcome, _ = honest
    assert np.array_equal(outcome.raw_sum, server.raw_sum)
    assert set(outcome.uploads) == set(IDS)
    for client_id in IDS:
        assert np.array_equal(outcome.uploads[client_id], server.received_updates[client_id])
    assert np.array_equal(outcome.raw_sum, add_mod([outcome.uploads[i] for i in IDS]))


@pytest.mark.parametrize("client_id", IDS)
def test_each_client_sees_the_messages_of_a_round_in_protocol_order(honest, client_id):
    """Design section 6: the message types come in order and have the right lengths."""
    _, _, outcome, _ = honest
    assert steps_of(outcome.transcript, client_id) == HONEST_STEPS


def test_the_transcript_holds_nothing_but_the_messages_between_server_and_clients(honest):
    """local.py: eight messages for each of the five clients, and no others."""
    _, _, outcome, _ = honest
    assert len(outcome.transcript) == 5 * len(HONEST_STEPS)


def test_tamper_is_called_for_every_server_to_client_message(honest):
    """local.py: tamper sees each message that the server sends."""
    _, _, outcome, seen_by_tamper = honest
    from_server = [
        (receiver, msg_type, length)
        for sender, receiver, msg_type, length in outcome.transcript
        if sender == "server"
    ]
    assert Counter(seen_by_tamper) == Counter(from_server)


def test_a_round_without_defence_b_has_no_fingerprint_messages(signing_keys, roster):
    """Design section 6 step 3: the fingerprint step exists only with defence B on."""
    server, clients = make_parties(signing_keys, roster, defence_b=False)
    outcome = run_round(server, clients, 1)
    expected = [
        step
        for step in HONEST_STEPS
        if step[1] not in (MsgType.FINGERPRINT, MsgType.FINGERPRINT_LIST)
    ]
    assert outcome.completed is True
    for client_id in IDS:
        assert steps_of(outcome.transcript, client_id) == expected


def test_a_dropped_message_ends_the_round_by_timeouts(signing_keys, roster):
    """local.py: if the round stalls, on_timeout ends it for the server and the clients."""
    server, clients = make_parties(signing_keys, roster)

    def drop(client_id, msg_type, body):
        if client_id == 2 and msg_type == MsgType.ROUND_MSG:
            return None
        return body

    outcome = run_round(server, clients, 1, tamper=drop)
    assert outcome.completed is False
    assert outcome.raw_sum is None
    assert outcome.uploads == {}
    assert outcome.server_aborted is True
    assert outcome.aborted_clients == set(IDS)
    assert server.state == ServerState.IDLE
    for client in clients.values():
        assert client.state == ClientState.IDLE


def test_a_lost_result_means_the_round_is_not_completed(signing_keys, roster):
    """local.py: completed needs a sum at the server and RESULT at all five clients."""
    server, clients = make_parties(signing_keys, roster)

    def drop(client_id, msg_type, body):
        if client_id == 2 and msg_type == MsgType.RESULT:
            return None
        return body

    outcome = run_round(server, clients, 1, tamper=drop)
    assert outcome.completed is False
    assert outcome.raw_sum is not None
    assert set(outcome.uploads) == set(IDS)
    assert outcome.aborted_clients == {2}
    assert outcome.server_aborted is False


def test_one_changed_byte_in_one_round_message_aborts_all_clients(signing_keys, roster):
    """Design section 11: with defence B different fingerprints stop every client."""
    server, clients = make_parties(signing_keys, roster)

    def flip(client_id, msg_type, body):
        if client_id == 2 and msg_type == MsgType.ROUND_MSG:
            # The lowest byte of the last weight: the message stays well formed.
            return body[:-1] + bytes([body[-1] ^ 1])
        return body

    outcome = run_round(server, clients, 1, tamper=flip)
    assert outcome.completed is False
    assert outcome.raw_sum is None
    assert outcome.uploads == {}
    assert outcome.aborted_clients == set(IDS)
    assert outcome.server_aborted is True
    assert not any(client.uploaded for client in clients.values())
