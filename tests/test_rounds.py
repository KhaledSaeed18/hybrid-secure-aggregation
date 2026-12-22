"""The acceptance table of the protocol (design specification, section 11).

Every comparison of sums is an exact equality of uint32 vectors, against the encoded
vectors that the clients really used (design section 8).
"""
import numpy as np
import pytest

from secagg.attack import (
    ATTACKED_POSITIONS,
    MaliciousServer,
    reconstruct_input,
    recover_target_update,
)
from secagg.client import Client
from secagg.data import default_sample
from secagg.encoding import add_mod, decode_sum
from secagg.local import run_round
from secagg.model import init_weights
from secagg.server import Server
from secagg.wire import MsgType

IDS = (1, 2, 3, 4, 5)
LEARNING_RATE = 0.1
TARGETS = (1, 4)


@pytest.fixture
def make_clients(signing_keys, roster):
    """Build five new clients; defence_a may be given per client id."""

    def build(defence_a, defence_b):
        if isinstance(defence_a, bool):
            defence_a = dict.fromkeys(IDS, defence_a)
        return {
            i: Client(
                i,
                signing_keys[i],
                roster,
                default_sample(i),
                defence_a=defence_a[i],
                defence_b=defence_b,
            )
            for i in IDS
        }

    return build


def honest_server(defence_b):
    return Server(init_weights(4), LEARNING_RATE, expect_fingerprints=defence_b)


def attack_server(target_id, variant, defence_b):
    return MaliciousServer(
        init_weights(4),
        LEARNING_RATE,
        target_id,
        variant=variant,
        expect_fingerprints=defence_b,
    )


def true_sum(clients):
    return add_mod([clients[i].encoded_update for i in IDS])


def assert_all_uploaded_and_nobody_noticed(outcome, clients):
    assert outcome.completed is True
    assert outcome.aborted_clients == set()
    assert outcome.server_aborted is False
    assert set(outcome.uploads) == set(IDS)
    for client in clients.values():
        assert client.uploaded is True
        assert client.abort_reason is None


def assert_stopped_before_any_upload(server, outcome, clients):
    assert outcome.completed is False
    assert outcome.aborted_clients == set(IDS)
    assert outcome.uploads == {}
    assert outcome.raw_sum is None
    assert server.received_updates == {}
    assert server.raw_sum is None
    assert not any(entry[2] == MsgType.MASKED_UPDATE for entry in outcome.transcript)
    for client in clients.values():
        assert client.uploaded is False
        assert client.result is None


@pytest.mark.parametrize("defence_b", [False, True], ids=["b_off", "b_on"])
@pytest.mark.parametrize("defence_a", [False, True], ids=["a_off", "a_on"])
def test_an_honest_server_gets_the_true_sum(make_clients, defence_a, defence_b):
    """Table row "honest, any, any": the sum equals the true sum exactly."""
    server = honest_server(defence_b)
    clients = make_clients(defence_a, defence_b)
    outcome = run_round(server, clients, 1)
    assert_all_uploaded_and_nobody_noticed(outcome, clients)
    assert np.array_equal(outcome.raw_sum, true_sum(clients))
    for client in clients.values():
        assert np.array_equal(client.result, decode_sum(outcome.raw_sum))


@pytest.mark.parametrize("target_id", TARGETS)
def test_suppression_with_no_defence_reveals_the_targets_update(make_clients, target_id):
    """Table row "suppression, off, off": the attack works and the input is rebuilt."""
    server = attack_server(target_id, "suppression", defence_b=False)
    clients = make_clients(False, False)
    outcome = run_round(server, clients, 1)
    assert outcome.completed is True
    target = clients[target_id]
    assert np.array_equal(
        outcome.raw_sum[ATTACKED_POSITIONS], target.encoded_update[ATTACKED_POSITIONS]
    )
    for client_id in IDS:
        if client_id != target_id:
            update = clients[client_id].encoded_update
            assert not np.any(update[ATTACKED_POSITIONS])
            assert np.any(update[-10:])
    rebuilt = reconstruct_input(recover_target_update(outcome.raw_sum), LEARNING_RATE)
    image, _ = default_sample(target_id)
    assert np.allclose(rebuilt, image, rtol=0, atol=1e-4)


@pytest.mark.parametrize("target_id", TARGETS)
def test_defence_a_alone_hides_the_sum_under_suppression(make_clients, target_id):
    """Table row "suppression, on, off": all upload, the sum is useless, nobody notices."""
    server = attack_server(target_id, "suppression", defence_b=False)
    clients = make_clients(True, False)
    outcome = run_round(server, clients, 1)
    assert_all_uploaded_and_nobody_noticed(outcome, clients)
    assert not np.array_equal(outcome.raw_sum, true_sum(clients))
    target = clients[target_id].encoded_update
    matching = np.sum(outcome.raw_sum[ATTACKED_POSITIONS] == target[ATTACKED_POSITIONS])
    assert matching < 10


@pytest.mark.parametrize("target_id", TARGETS)
def test_defence_b_alone_stops_suppression_before_any_upload(make_clients, target_id):
    """Table row "suppression, off, on": every client aborts before uploading."""
    server = attack_server(target_id, "suppression", defence_b=True)
    clients = make_clients(False, True)
    outcome = run_round(server, clients, 1)
    assert_stopped_before_any_upload(server, outcome, clients)


@pytest.mark.parametrize("target_id", TARGETS)
def test_both_defences_stop_suppression_before_any_upload(make_clients, target_id):
    """Table row "suppression, on, on": the same as B alone, because B acts first."""
    server = attack_server(target_id, "suppression", defence_b=True)
    clients = make_clients(True, True)
    outcome = run_round(server, clients, 1)
    assert_stopped_before_any_upload(server, outcome, clients)


@pytest.mark.parametrize("target_id", TARGETS)
def test_the_learning_rate_variant_with_no_defence_gives_the_whole_update(
    make_clients, target_id
):
    """Table row "learning-rate, off, off": the sum is the target's update everywhere."""
    server = attack_server(target_id, "learning_rate", defence_b=False)
    clients = make_clients(False, False)
    outcome = run_round(server, clients, 1)
    assert outcome.completed is True
    assert np.array_equal(outcome.raw_sum, clients[target_id].encoded_update)


@pytest.mark.parametrize("target_id", TARGETS)
def test_defence_a_alone_hides_the_sum_under_the_learning_rate_variant(
    make_clients, target_id
):
    """Table row "learning-rate, on, off": as the A-only row of the suppression attack."""
    server = attack_server(target_id, "learning_rate", defence_b=False)
    clients = make_clients(True, False)
    outcome = run_round(server, clients, 1)
    assert_all_uploaded_and_nobody_noticed(outcome, clients)
    assert not np.array_equal(outcome.raw_sum, true_sum(clients))
    assert np.sum(outcome.raw_sum == clients[target_id].encoded_update) < 10


@pytest.mark.parametrize("target_id", TARGETS)
def test_defence_b_alone_stops_the_learning_rate_variant(make_clients, target_id):
    """Table row "learning-rate, off, on": as the B-only row of the suppression attack."""
    server = attack_server(target_id, "learning_rate", defence_b=True)
    clients = make_clients(False, True)
    outcome = run_round(server, clients, 1)
    assert_stopped_before_any_upload(server, outcome, clients)


def test_mixed_switches_for_defence_a_give_a_wrong_sum(make_clients):
    """Design section 6, defence switches: a mixed setting makes masks fail to cancel."""
    server = honest_server(defence_b=True)
    clients = make_clients({1: True, 2: True, 3: True, 4: False, 5: False}, True)
    outcome = run_round(server, clients, 1)
    assert outcome.completed is True
    assert not np.array_equal(outcome.raw_sum, true_sum(clients))


def test_a_second_honest_round_also_gets_the_true_sum(make_clients):
    """Design section 6: a greater round number is accepted after a completed round."""
    server = honest_server(defence_b=True)
    clients = make_clients(True, True)
    assert run_round(server, clients, 1).completed is True
    server.apply_result()
    outcome = run_round(server, clients, 2)
    assert_all_uploaded_and_nobody_noticed(outcome, clients)
    assert np.array_equal(outcome.raw_sum, true_sum(clients))
    for client in clients.values():
        assert client.completed_rounds == 2


def test_the_clients_refuse_a_repeated_round_number(make_clients):
    """DS-8: a round number that is not greater than the last one is refused."""
    server = honest_server(defence_b=True)
    clients = make_clients(True, True)
    assert run_round(server, clients, 1).completed is True
    outcome = run_round(server, clients, 1)
    assert outcome.completed is False
    assert outcome.aborted_clients == set(IDS)
    assert outcome.uploads == {}
    assert outcome.raw_sum is None
    for client in clients.values():
        assert client.completed_rounds == 1


def test_a_missing_client_stops_the_round_without_a_sum(make_clients):
    """Design section 13, rounds: a missing client stops the round."""
    server = honest_server(defence_b=True)
    clients = make_clients(True, True)

    def cut_off_client_3(client_id, msg_type, body):
        return None if client_id == 3 else body

    outcome = run_round(server, clients, 1, tamper=cut_off_client_3)
    assert outcome.completed is False
    assert outcome.raw_sum is None
    assert server.raw_sum is None
    assert outcome.uploads == {}
    assert outcome.server_aborted is True
    # Client 3 never heard of the round, so it has nothing to abort.
    assert outcome.aborted_clients == {1, 2, 4, 5}
