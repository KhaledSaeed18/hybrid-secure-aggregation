"""Checks the malicious server (design specification, section 10; interfaces, attack.py)."""
import struct

import numpy as np
import pytest

from secagg.attack import (
    ATTACKED_POSITIONS,
    DifferencingServer,
    MaliciousServer,
    build_server,
    reconstruct_input,
    recover_target_update,
)
from secagg.encoding import decode_sum
from secagg.model import compute_update, init_weights
from secagg.server import Server

D = 25_450
IDS = (1, 2, 3, 4, 5)
ROUND = 3
LEARNING_RATE = 0.1

# Byte ranges of the round message (design section 5): 56 header bytes, then the weights.
LR_BYTES = slice(40, 48)
W1_BYTES = slice(56, 56 + 8 * 32 * 784)
B1_BYTES = slice(W1_BYTES.stop, W1_BYTES.stop + 8 * 32)


def honest_message():
    server = Server(init_weights(2), LEARNING_RATE)
    server.start_round(ROUND)
    return server.round_message_for(1)


def malicious_server(target_id, variant):
    server = MaliciousServer(init_weights(2), LEARNING_RATE, target_id, variant=variant)
    server.start_round(ROUND)
    return server


def others(target_id):
    return [client_id for client_id in IDS if client_id != target_id]


@pytest.mark.parametrize("target_id", [0, 6])
def test_a_target_outside_the_five_clients_is_rejected(target_id):
    """attack.py: ValueError for a target outside 1..5."""
    with pytest.raises(ValueError):
        MaliciousServer(init_weights(2), LEARNING_RATE, target_id)


def test_an_unknown_variant_is_rejected():
    """attack.py: the variant is "suppression" or "learning_rate"."""
    with pytest.raises(ValueError):
        MaliciousServer(init_weights(2), LEARNING_RATE, 1, variant="other")


@pytest.mark.parametrize("variant", ["suppression", "learning_rate"])
@pytest.mark.parametrize("target_id", IDS)
def test_the_target_receives_the_honest_round_message(target_id, variant):
    """Design section 10: the target's message equals the honest one byte for byte."""
    server = malicious_server(target_id, variant)
    assert server.round_message_for(target_id) == honest_message()


@pytest.mark.parametrize("target_id", [1, 4])
def test_suppression_changes_only_w1_and_b1_for_the_other_clients(target_id):
    """Design section 10: the others get W1 = 0 and b1 = -1, all other bytes unchanged."""
    server = malicious_server(target_id, "suppression")
    honest = honest_message()
    for client_id in others(target_id):
        message = server.round_message_for(client_id)
        assert len(message) == len(honest)
        assert message[: W1_BYTES.start] == honest[: W1_BYTES.start]
        assert message[W1_BYTES] == bytes(8 * 32 * 784)
        assert message[B1_BYTES] == struct.pack(">d", -1.0) * 32
        assert message[B1_BYTES.stop :] == honest[B1_BYTES.stop :]


@pytest.mark.parametrize("target_id", [1, 4])
def test_the_variant_changes_only_the_learning_rate_for_the_other_clients(target_id):
    """Design section 10, second variant: the others get learning rate 0, nothing else."""
    server = malicious_server(target_id, "learning_rate")
    honest = honest_message()
    expected = honest[: LR_BYTES.start] + struct.pack(">d", 0.0) + honest[LR_BYTES.stop :]
    for client_id in others(target_id):
        assert server.round_message_for(client_id) == expected


def test_the_attacked_positions_are_w1_b1_and_w2_but_not_b2():
    """attack.py: everything except the last 10 positions, which are b2."""
    attacked = np.arange(D)[ATTACKED_POSITIONS]
    assert np.array_equal(attacked, np.arange(D - 10))


def test_the_recovered_update_is_the_decoded_sum():
    """attack.py: recover_target_update returns decode_sum(raw_sum)."""
    raw_sum = np.random.default_rng(5).integers(0, 2**32, size=D, dtype=np.uint32)
    recovered = recover_target_update(raw_sum)
    assert recovered.dtype == np.float64
    assert np.array_equal(recovered, decode_sum(raw_sum))


@pytest.mark.parametrize("label", [0, 7])
def test_the_input_is_reconstructed_from_an_exact_update(label):
    """attack.py: the input is gW1[k, :] / gb1[k] for the unit with the largest gb1."""
    x = np.random.default_rng(6).random(784)
    update = compute_update(*init_weights(2), LEARNING_RATE, x, label)
    rebuilt = reconstruct_input(update, LEARNING_RATE)
    assert rebuilt.shape == (784,)
    assert rebuilt.dtype == np.float64
    assert np.allclose(rebuilt, x, rtol=0, atol=1e-9)


def test_reconstruction_with_learning_rate_0_is_rejected():
    """attack.py: ValueError if the learning rate is 0."""
    x = np.random.default_rng(6).random(784)
    update = compute_update(*init_weights(2), LEARNING_RATE, x, 1)
    with pytest.raises(ValueError):
        reconstruct_input(update, 0.0)


def test_reconstruction_with_an_all_zero_gb1_is_rejected():
    """attack.py: ValueError if every gb1 is 0."""
    update = np.ones(D)
    update[32 * 784 : 32 * 784 + 32] = 0.0
    with pytest.raises(ValueError):
        reconstruct_input(update, LEARNING_RATE)


@pytest.mark.parametrize("attack, kind", [
    (None, Server), ("suppression", MaliciousServer), ("learning_rate", MaliciousServer),
    ("difference", DifferencingServer),
])
def test_build_server_returns_the_server_for_the_attack(attack, kind):
    """attack.py: one function chooses the server, and passes the options of Server on."""
    server = build_server(init_weights(0), LEARNING_RATE, attack=attack, target_id=3,
                          recovery=True, expect_fingerprints=False)
    assert type(server) is kind
    assert server.recovery is True
    if attack is not None:
        assert server.target_id == 3
    if kind is MaliciousServer:
        assert server.variant == attack


def test_build_server_refuses_an_unknown_attack():
    """attack.py: ValueError for a kind of attack that does not exist."""
    with pytest.raises(ValueError):
        build_server(init_weights(0), LEARNING_RATE, attack="unknown")
