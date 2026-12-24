"""Rounds with dropout recovery (design specification, section 12b), in one process.

Sums are compared as uint32 vectors, exactly, with the encoded updates that the clients used.
Where a test plays a malicious server, it first runs the honest steps with `play_until` and
then hands the clients messages of its own.
"""
import itertools
import os
from collections import deque

import numpy as np
import pytest
from cryptography.hazmat.primitives.asymmetric import dh

from secagg import client as client_module
from secagg.attack import (
    ATTACKED_POSITIONS,
    DifferencingServer,
    MaliciousServer,
    difference_of_sums,
    reconstruct_input,
    recover_target_update,
)
from secagg.client import Client, ClientState
from secagg.data import default_sample
from secagg.encoding import add_mod, decode_sum
from secagg.evidence import verify_evidence
from secagg.group15 import G, P, Q
from secagg.identity import sign
from secagg.kex import _dh_numbers, new_dh_key
from secagg.local import run_round
from secagg.masks import derive_mask_key, mask_vector
from secagg.model import flatten, init_weights
from secagg.params import D
from secagg.recovery import rebuild_exponent, secret_from_exponent, self_mask
from secagg.roundmsg import RoundMessage, encode, fingerprint
from secagg.server import Server, ServerState
from secagg.shamir import combine
from secagg.training import max_difference, plain_round, train_secure, weights_from_sums
from secagg.wire import MsgType
from secagg.cohort import Cohort

FIVE = Cohort(5)  # the default number of clients

IDS = (1, 2, 3, 4, 5)
ROUND = 7
R = ROUND.to_bytes(8, "big")
RATE = 0.1
UPLOAD, SIG, SHARES_OUT = (
    MsgType.MASKED_UPDATE, MsgType.SURVIVOR_SIG, MsgType.UNMASK_SHARES)


@pytest.fixture
def make_clients(signing_keys, roster):
    def build(defence_a=True, defence_b=True, recovery=True, **options):
        return {i: Client(i, signing_keys[i], roster, default_sample(i), defence_a=defence_a,
                          defence_b=defence_b, recovery=recovery, **options) for i in IDS}
    return build


def make_server(defence_a=True, defence_b=True, cls=Server, args=(), **options):
    return cls(init_weights(4), RATE, *args, expect_fingerprints=defence_b,
               expect_defence_a=defence_a, **options)


def honest(**options):
    return make_server(recovery=True, **options)


def true_sum(clients, ids):
    return add_mod([clients[i].encoded_update for i in ids])


def round_secrets(client):
    """The attributes that hold something of a running round."""
    names = ("_dh_key", "_channel_key", "_seed", "_held", "_t", "_h", "_pubs", "_cpubs",
             "_flags", "_own_survivor_sig", "_round_msg", "_own_advert")
    return {name for name in names if getattr(client, name) is not None}


def play_until(server, clients, stop, round_no=ROUND):
    """Run a round until every client waits for a server message of type `stop`.

    Returns {client id: body} of the messages of that type. Neither they nor anything after
    them is delivered.
    """
    queue = deque((i, m) for i, ms in server.start_round(round_no).items() for m in ms)
    held = {}
    while queue:
        i, (msg_type, body) = queue.popleft()
        if i in held or msg_type == stop:
            held.setdefault(i, body)
            continue
        for reply in clients[i].handle(msg_type, body):
            for j, messages in server.handle(i, *reply).items():
                queue.extend((j, m) for m in messages)
    assert len(held) == 5
    return held


def survivor_body(flags):
    return R + bytes(flags)


def request_body(flags, signatures):
    return R + bytes(flags) + b"".join(signatures.get(i, bytes(384)) for i in IDS)


def is_abort(replies, client_id):
    return replies == [(MsgType.ABORT, R + bytes([client_id]))]


# --- rounds that complete


@pytest.mark.parametrize("defence_b", [False, True], ids=["b_off", "b_on"])
@pytest.mark.parametrize("defence_a", [False, True], ids=["a_off", "a_on"])
def test_with_nobody_missing_the_sum_is_the_true_sum(make_clients, defence_a, defence_b):
    """Section 12b: the self masks are removed also when nobody is missing."""
    server = honest(defence_a=defence_a, defence_b=defence_b)
    clients = make_clients(defence_a, defence_b)
    outcome = run_round(server, clients, ROUND)
    assert outcome.completed is True
    assert outcome.survivors == server.survivors == IDS
    assert np.array_equal(outcome.raw_sum, true_sum(clients, IDS))
    assert not np.array_equal(add_mod(list(outcome.uploads.values())), outcome.raw_sum)
    for client in clients.values():
        assert client.survivors == IDS
        assert np.array_equal(client.average, decode_sum(outcome.raw_sum) / 5)


@pytest.mark.parametrize("closed", [True, False], ids=["connection closed", "silent"])
@pytest.mark.parametrize("missing", [
    ids for size in (1, 2) for ids in itertools.combinations(IDS, size)], ids=str)
def test_clients_missing_before_the_upload_are_left_out_of_the_sum(make_clients, missing, closed):
    """Section 12b: one or two missing. The sum is the true sum of the others, exactly."""
    server, clients = honest(), make_clients()
    outcome = run_round(server, clients, ROUND, dropouts=dict.fromkeys(missing, UPLOAD),
                        connections_close=closed)
    left = tuple(i for i in IDS if i not in missing)
    assert outcome.completed is True
    assert outcome.dropped_clients == set(missing)
    assert outcome.survivors == left == tuple(sorted(outcome.uploads))
    assert np.array_equal(outcome.raw_sum, true_sum(clients, left))
    for i in left:
        assert clients[i].survivors == left
        assert np.array_equal(clients[i].average, decode_sum(outcome.raw_sum) / len(left))


@pytest.mark.parametrize("defence_a, defence_b", [(False, False), (True, False), (False, True)])
def test_two_missing_with_other_defence_settings(make_clients, defence_a, defence_b):
    """Section 12b, step 7: the mask key of the pair with and without h."""
    server = honest(defence_a=defence_a, defence_b=defence_b)
    clients = make_clients(defence_a, defence_b)
    outcome = run_round(server, clients, ROUND, dropouts={1: UPLOAD, 4: UPLOAD})
    assert outcome.completed is True
    assert np.array_equal(outcome.raw_sum, true_sum(clients, (2, 3, 5)))


@pytest.mark.parametrize("closed", [True, False], ids=["connection closed", "silent"])
@pytest.mark.parametrize("moment", [SIG, SHARES_OUT], ids=["before signing", "before release"])
@pytest.mark.parametrize("missing", [(4,), (1, 5)], ids=str)
def test_a_client_that_disappears_after_its_upload_stays_in_the_sum(
        make_clients, missing, moment, closed):
    """Section 12b: its seed is rebuilt from the shares of the others."""
    server, clients = honest(), make_clients()
    outcome = run_round(server, clients, ROUND, dropouts=dict.fromkeys(missing, moment),
                        connections_close=closed)
    assert outcome.completed is True
    assert outcome.survivors == IDS
    assert np.array_equal(outcome.raw_sum, true_sum(clients, IDS))


def test_losses_before_and_after_the_upload_in_one_round(make_clients):
    """Section 12b: three clients remain at the end, and the sum has four updates."""
    server, clients = honest(), make_clients()
    outcome = run_round(server, clients, ROUND, dropouts={2: UPLOAD, 5: SHARES_OUT})
    assert outcome.completed is True
    assert np.array_equal(outcome.raw_sum, true_sum(clients, (1, 3, 4, 5)))


@pytest.mark.parametrize("dropouts, uploads", [
    ({1: UPLOAD, 3: UPLOAD, 4: UPLOAD}, 2),
    ({1: SIG, 3: SIG, 4: SIG}, 5),
    ({1: SHARES_OUT, 3: SHARES_OUT, 4: SHARES_OUT}, 5),
    ({1: UPLOAD, 3: SIG, 4: SHARES_OUT}, 4),
], ids=["uploads", "signatures", "shares", "one in each step"])
@pytest.mark.parametrize("closed", [True, False], ids=["connection closed", "silent"])
def test_three_missing_clients_end_the_round_without_a_sum(
        make_clients, dropouts, uploads, closed):
    """Section 12b: with fewer than three answers the server aborts."""
    server, clients = honest(), make_clients()
    outcome = run_round(server, clients, ROUND, dropouts=dropouts, connections_close=closed)
    assert outcome.completed is False
    assert outcome.server_aborted is True
    assert outcome.raw_sum is None and server.survivors is None
    assert len(outcome.uploads) <= uploads
    for upload_id, upload in outcome.uploads.items():
        assert np.mean(upload == clients[upload_id].encoded_update) < 0.01
    for client in clients.values():
        assert client.state is ClientState.IDLE and client.result is None
        assert round_secrets(client) == set()


@pytest.mark.parametrize("moment", [
    MsgType.KEY_ADVERT, MsgType.SHARES, MsgType.FINGERPRINT], ids=lambda m: m.name)
@pytest.mark.parametrize("closed", [True, False], ids=["connection closed", "silent"])
def test_a_client_missing_in_the_first_steps_still_ends_the_round(make_clients, moment, closed):
    """Section 12b, limits: steps 1 to 3 need all five clients."""
    server, clients = honest(), make_clients()
    outcome = run_round(server, clients, ROUND, dropouts={2: moment}, connections_close=closed)
    assert outcome.completed is False
    assert outcome.server_aborted is True
    assert outcome.uploads == {}


def test_without_recovery_a_missing_client_ends_the_round(make_clients):
    """Section 12b: nothing changes when the extension is off."""
    server, clients = make_server(), make_clients(recovery=False)
    outcome = run_round(server, clients, ROUND, dropouts={2: UPLOAD})
    assert outcome.completed is False and outcome.raw_sum is None


def test_recovery_works_together_with_signed_round_messages(
        make_clients, outsider_key, public_keys, roster):
    """Sections 12a and 12b: the server signs the T of the round with ten public values."""
    server = honest(signing_key=outsider_key)
    clients = make_clients(server_key=outsider_key.public_key())
    outcome = run_round(server, clients, ROUND, dropouts={3: UPLOAD})
    assert outcome.completed is True
    assert np.array_equal(outcome.raw_sum, true_sum(clients, (1, 2, 4, 5)))
    assert all(client.evidence is None for client in clients.values())


def test_evidence_is_still_found_with_recovery_on(make_clients, outsider_key, roster):
    """Sections 12a and 12b: the records hold for the public keys alone."""
    server = make_server(cls=MaliciousServer, args=(1,), recovery=True, signing_key=outsider_key)
    clients = make_clients(server_key=outsider_key.public_key())
    outcome = run_round(server, clients, ROUND)
    assert outcome.uploads == {}
    for client in clients.values():
        assert verify_evidence(client.evidence, outsider_key.public_key(), roster)


@pytest.mark.parametrize("server_on, client_on", [(True, False), (False, True)])
def test_a_mixed_setting_stops_before_any_upload(make_clients, server_on, client_on):
    """Section 12b: all parties must use the same setting."""
    server = make_server(recovery=server_on)
    outcome = run_round(server, make_clients(recovery=client_on), ROUND)
    assert outcome.completed is False and outcome.uploads == {}


def test_the_added_bytes_of_a_round(make_clients):
    """Section 12b, limits: the measured cost for one client, 12,962 bytes of bodies."""
    def bytes_per_client(recovery):
        server = make_server(recovery=recovery)
        transcript = run_round(server, make_clients(recovery=recovery), ROUND).transcript
        total = sum(length for *_, length in transcript)
        assert total % 5 == 0
        return total // 5
    assert bytes_per_client(True) - bytes_per_client(False) == 12_962


# --- averages and training


def test_the_average_is_taken_over_the_survivors(make_clients):
    """Section 12b, step 7: divided by the number of survivors."""
    server, clients = honest(), make_clients()
    before = flatten(*server.weights)
    outcome = run_round(server, clients, ROUND, dropouts={1: UPLOAD, 2: UPLOAD})
    old = server.weights
    server.apply_result()
    expected = before + decode_sum(outcome.raw_sum) / 3
    assert np.allclose(flatten(*server.weights), expected, rtol=0, atol=1e-15)
    three = {i: default_sample(i) for i in (3, 4, 5)}
    assert max_difference(server.weights, plain_round(old, RATE, three)) < 1e-7
    rebuilt = weights_from_sums(old, [outcome.raw_sum], [3])[0]
    assert max_difference(rebuilt, server.weights) < 1e-15


def test_weights_from_sums_needs_one_count_for_each_sum():
    """Interfaces, training.py."""
    with pytest.raises(ValueError):
        weights_from_sums(init_weights(0), [np.zeros(D, np.uint32)], [3, 3])


def test_training_with_recovery_on_gives_the_same_model(make_clients):
    """Interfaces, training.py: several rounds with recovery."""
    samples = {i: default_sample(i) for i in IDS}
    with_recovery = train_secure(honest(), make_clients(), samples, 2)
    without = train_secure(make_server(), make_clients(recovery=False), samples, 2)
    assert with_recovery.completed_rounds == 2
    assert max_difference(with_recovery.weights, without.weights) == 0


# --- the defences with recovery on


def test_defence_a_alone_still_hides_the_sum_under_suppression(make_clients):
    """DS-23, all five survive: the masks between the target and the others stay."""
    server = make_server(defence_b=False, cls=MaliciousServer, args=(1,), recovery=True)
    clients = make_clients(True, False)
    outcome = run_round(server, clients, ROUND)
    assert outcome.completed is True
    target = clients[1].encoded_update
    assert np.mean(outcome.raw_sum == true_sum(clients, IDS)) < 0.01
    assert np.mean(outcome.raw_sum == target) < 0.01


@pytest.mark.parametrize("missing", [(2,), (2, 3)], ids=str)
def test_declaring_others_missing_does_not_open_the_target_with_defence_a(make_clients, missing):
    """DS-23: at least two survivors with the other message still share masks with it."""
    server = make_server(defence_b=False, cls=MaliciousServer, args=(1,), recovery=True)
    clients = make_clients(True, False)
    outcome = run_round(server, clients, ROUND, dropouts=dict.fromkeys(missing, UPLOAD))
    assert outcome.completed is True
    assert np.mean(outcome.raw_sum == clients[1].encoded_update) < 0.01


def test_defence_b_alone_stops_suppression_before_any_upload(make_clients):
    """DS-23: defence B is unchanged."""
    server = make_server(defence_a=False, cls=MaliciousServer, args=(1,), recovery=True)
    clients = make_clients(False, True)
    outcome = run_round(server, clients, ROUND)
    assert outcome.completed is False
    assert outcome.uploads == {} and outcome.aborted_clients == set(IDS)


def test_with_no_defence_suppression_still_works_among_three_survivors(make_clients):
    """Section 12b: with both defences off the attack works inside the smaller sum."""
    server = make_server(False, False, cls=MaliciousServer, args=(1,), recovery=True)
    clients = make_clients(False, False)
    outcome = run_round(server, clients, ROUND, dropouts={2: UPLOAD, 3: UPLOAD})
    target = clients[1].encoded_update
    assert np.array_equal(outcome.raw_sum[ATTACKED_POSITIONS], target[ATTACKED_POSITIONS])


class TwoMessageServer(Server):
    """Sends another model to clients 4 and 5."""

    def round_message_for(self, client_id):
        weights = init_weights(99) if client_id in (4, 5) else self.weights
        return encode(
            RoundMessage(self.round_no, self.learning_rate, *weights, local_steps=1), FIVE)


def test_limit_defence_a_alone_does_not_cover_disagreement_with_missing_clients(make_clients):
    """DS-23: the server gets the correct sum of clients 1 to 3, and no single update."""
    clients = make_clients(True, False)
    server = make_server(defence_b=False, cls=TwoMessageServer, recovery=True)
    outcome = run_round(server, clients, ROUND, dropouts={4: UPLOAD, 5: UPLOAD})
    assert outcome.completed is True
    assert np.array_equal(outcome.raw_sum, true_sum(clients, (1, 2, 3)))
    for i in (1, 2, 3):
        assert not np.array_equal(outcome.raw_sum, clients[i].encoded_update)
        assert np.mean(outcome.uploads[i] == clients[i].encoded_update) < 0.01
    # The same messages with everybody in the sum: now the masks do not cancel.
    clients = make_clients(True, False)
    server = make_server(defence_b=False, cls=TwoMessageServer, recovery=True)
    outcome = run_round(server, clients, ROUND)
    assert np.mean(outcome.raw_sum == true_sum(clients, IDS)) < 0.01


@pytest.mark.parametrize("target", [1, 4])
def test_limit_the_difference_of_two_sums_is_the_update_of_the_client_left_out(
        make_clients, target):
    """Section 12b, limits: this documents a LIMIT, not a guarantee. Both defences are on."""
    server = make_server(cls=DifferencingServer, args=(target,))
    clients = make_clients(True, True)
    first = run_round(server, clients, ROUND)
    update = clients[target].encoded_update
    server.apply_result()
    second = run_round(server, clients, ROUND + 1)
    assert first.completed is True and second.completed is True
    assert first.survivors == IDS and target not in second.survivors
    # The target was alive, uploaded, and was told that the round is over for it.
    assert clients[target].uploaded is True
    assert clients[target].abort_reason == "the server aborted the round"
    difference = difference_of_sums(first.raw_sum, second.raw_sum)
    assert np.array_equal(difference, update)
    rebuilt = reconstruct_input(recover_target_update(difference), RATE)
    assert np.allclose(rebuilt, default_sample(target)[0], rtol=0, atol=1e-4)


# --- a malicious server in the last steps


def sign_list(client, flags):
    """Give one client a survivor list and return its signature."""
    ((msg_type, body),) = client.handle(MsgType.SURVIVORS, survivor_body(flags))
    assert msg_type == SIG
    assert body[:14] == R + bytes([client.client_id]) + bytes(flags)
    return body[14:]


def at_survivors(make_clients, **options):
    clients = make_clients(**options)
    server = honest(**options)
    play_until(server, clients, MsgType.SURVIVORS)
    return server, clients


def test_of_two_different_survivor_lists_at_most_one_gets_any_shares(make_clients):
    """DS-21: five clients cannot give two lists three signatures each. The clients that were
    shown the other list release nothing."""
    _, clients = at_survivors(make_clients)
    list_a, list_b = (1, 1, 1, 0, 0), (0, 0, 1, 1, 1)
    # Only client 3 is in both lists, and it signs one of them.
    signed_a = {i: sign_list(clients[i], list_a) for i in (1, 2)}
    signed_b = {i: sign_list(clients[i], list_b) for i in (3, 4, 5)}
    assert is_abort(clients[3].handle(MsgType.SURVIVORS, survivor_body(list_a)), 3)
    for i in (1, 2):
        # The other signatures are genuine, for this round and run, but for the other list.
        request = request_body(list_a, signed_a)
        assert is_abort(clients[i].handle(MsgType.UNMASK_REQUEST, request), i)
        assert clients[i]._held is None
    ((msg_type, _),) = clients[4].handle(MsgType.UNMASK_REQUEST, request_body(list_b, signed_b))
    assert msg_type == SHARES_OUT  # one list only can reach three


def test_signatures_for_another_list_do_not_count(make_clients):
    """DS-21: the slots hold genuine signatures, but two of them are for another list."""
    _, clients = at_survivors(make_clients)
    mine, other = (1, 1, 1, 1, 1), (0, 1, 1, 1, 1)
    signatures = {1: sign_list(clients[1], mine)}
    signatures |= {i: sign_list(clients[i], other) for i in (2, 3)}
    replies = clients[1].handle(MsgType.UNMASK_REQUEST, request_body(mine, signatures))
    assert is_abort(replies, 1)
    assert "client 2" in clients[1].abort_reason


def test_a_client_signs_no_list_that_leaves_it_out(make_clients):
    """Section 12b, step 5: its own flag must be 1."""
    _, clients = at_survivors(make_clients)
    replies = clients[2].handle(MsgType.SURVIVORS, survivor_body((1, 0, 1, 1, 1)))
    assert is_abort(replies, 2)
    assert round_secrets(clients[2]) == set()


def test_a_client_signs_no_list_of_two(make_clients):
    """Section 12b, step 5: at least three flags are 1."""
    _, clients = at_survivors(make_clients)
    replies = clients[2].handle(MsgType.SURVIVORS, survivor_body((1, 1, 0, 0, 0)))
    assert is_abort(replies, 2)


ALL = (1, 1, 1, 1, 1)


def at_request(make_clients, flags=ALL):
    """All survivors have signed one list. Returns the clients and the signatures."""
    _, clients = at_survivors(make_clients)
    return clients, {i: sign_list(clients[i], flags) for i in IDS if flags[i - 1]}


def test_changed_flags_in_the_request_are_refused(make_clients, signing_keys):
    """Section 12b, step 6. Every other client has signed the changed list, so only the
    comparison with the client's own list can refuse it."""
    _, clients = at_survivors(make_clients)
    t = clients[1]._t
    own = sign_list(clients[1], ALL)
    changed = (1, 1, 1, 1, 0)
    message = b"secagg/alive/v1" + R + t + bytes(changed)
    signatures = {i: sign(signing_keys[i], message) for i in (2, 3, 4)} | {1: own}
    replies = clients[1].handle(MsgType.UNMASK_REQUEST, request_body(changed, signatures))
    assert is_abort(replies, 1)
    assert "another survivor list" in clients[1].abort_reason


def test_a_second_request_in_one_round_gets_no_shares(make_clients):
    """DS-20 and DS-13: one release per round. The shares are gone after it."""
    clients, signatures = at_request(make_clients)
    request = request_body(ALL, signatures)
    ((msg_type, _),) = clients[1].handle(MsgType.UNMASK_REQUEST, request)
    assert msg_type == SHARES_OUT
    assert clients[1]._held is None and clients[1].state is ClientState.WAIT_RESULT
    assert is_abort(clients[1].handle(MsgType.UNMASK_REQUEST, request), 1)


def test_a_second_survivor_list_ends_the_round(make_clients):
    """DS-21: a client signs one list per round, even if the second one is the same."""
    _, clients = at_survivors(make_clients)
    sign_list(clients[1], ALL)
    assert is_abort(clients[1].handle(MsgType.SURVIVORS, survivor_body(ALL)), 1)


@pytest.mark.parametrize("message", ["request", "result"])
def test_a_message_in_the_place_of_the_survivor_list_ends_the_round(
        make_clients, signing_keys, message):
    """Section 12b, states: a request without a list, and a result without a list."""
    _, clients = at_survivors(make_clients)
    signed = b"secagg/alive/v1" + R + clients[1]._t + bytes(ALL)
    signatures = {i: sign(signing_keys[i], signed) for i in IDS}
    msg_type, body = {
        "request": (MsgType.UNMASK_REQUEST, request_body(ALL, signatures)),
        "result": (MsgType.RESULT, R + bytes(4 * D)),
    }[message]
    assert is_abort(clients[1].handle(msg_type, body), 1)
    assert clients[1].result is None and round_secrets(clients[1]) == set()


@pytest.mark.parametrize("stop", [
    MsgType.KEY_LIST, MsgType.SHARE_LIST, MsgType.ROUND_MSG, MsgType.FINGERPRINT_LIST,
    MsgType.SURVIVORS, MsgType.UNMASK_REQUEST, MsgType.RESULT], ids=lambda m: m.name)
@pytest.mark.parametrize("ending", ["abort", "timeout"])
def test_every_state_can_be_aborted_and_keeps_no_secret(make_clients, stop, ending):
    """Section 12b: ABORT is accepted in every state, and all secrets are erased."""
    clients = make_clients()
    play_until(honest(), clients, stop)
    client = clients[2]
    assert client.state is not ClientState.IDLE and round_secrets(client)
    if ending == "abort":
        assert client.handle(MsgType.ABORT, R + b"\x00") == []
    else:
        assert is_abort(client.on_timeout(), 2)
    assert client.state is ClientState.IDLE
    assert round_secrets(client) == set() and client.survivors is None


def test_a_completed_round_keeps_no_secret_on_either_side(make_clients):
    """Section 12b: erasure at the end of a round."""
    server, clients = honest(), make_clients()
    run_round(server, clients, ROUND, dropouts={2: UPLOAD})
    for client in clients.values():
        assert round_secrets(client) == set()
    assert server._adverts is None and server._mask_fingerprints is None


def test_a_late_upload_cannot_be_opened_by_declaring_its_sender_missing(make_clients):
    """Section 12b: with every pairwise mask stripped, the self mask still hides the update.

    The server holds the upload of client 3, declares it missing, and gets honest shares.
    """
    flags = (1, 1, 0, 1, 1)
    server, clients = at_survivors(make_clients)
    signatures = {i: sign_list(clients[i], flags) for i in (1, 2, 4, 5)}
    request = request_body(flags, signatures)
    released = {i: clients[i].handle(MsgType.UNMASK_REQUEST, request)[0][1]
                for i in (1, 2, 4, 5)}
    slot = {i: body[9 + 2 * 384:9 + 3 * 384] for i, body in released.items()}
    adverts = server._adverts
    pubs = {i: adverts[i][9:393] for i in IDS}
    x = rebuild_exponent(slot, pubs[3], FIVE)  # so the server knows the mask key of client 3
    h = fingerprint(server.round_message_for(3))
    stripped = server.received_updates[3].copy()
    for i in (1, 2, 4, 5):
        mask = mask_vector(derive_mask_key(secret_from_exponent(x, pubs[i]), ROUND, 3, i, h))
        stripped += mask if i < 3 else -mask
    update = clients[3].encoded_update
    assert np.mean(stripped == update) < 0.01
    # Only the self mask is left: with the seed, which nobody released, the update appears.
    assert np.array_equal(stripped - self_mask(clients[3]._seed, ROUND, 3), update)


# --- the encrypted shares in a round


def test_a_changed_share_entry_stops_the_client_before_fingerprint_and_upload(make_clients):
    """DS-24, with defence B off: no upload by the client that got the damaged entry."""
    def damage(client_id, msg_type, body):
        if client_id == 2 and msg_type == MsgType.SHARE_LIST:
            return body[:100] + bytes([body[100] ^ 1]) + body[101:]
        return body
    clients = make_clients(True, False)
    outcome = run_round(honest(defence_b=False), clients, ROUND, tamper=damage)
    assert clients[2].uploaded is False
    assert 2 not in outcome.uploads and 2 in outcome.aborted_clients


def test_a_round_message_before_the_shares_ends_the_round(make_clients):
    """DS-24: the share list comes first, whatever the server sends."""
    clients = make_clients(True, False)
    server = honest(defence_b=False)
    play_until(server, clients, MsgType.SHARE_LIST)
    for i, client in clients.items():
        replies = client.handle(MsgType.ROUND_MSG, server.round_message_for(i))
        assert is_abort(replies, i)
        assert client.uploaded is False and client.state is ClientState.IDLE


def test_a_share_list_of_an_earlier_round_is_refused(make_clients):
    """Section 12b: new channel keys in every round. The round field is made to match."""
    clients = make_clients()
    old = play_until(honest(), clients, MsgType.SHARE_LIST, ROUND)
    for client in clients.values():
        client.on_timeout()
    new = play_until(honest(), clients, MsgType.SHARE_LIST, ROUND + 1)
    body = new[1][:8] + old[1][8:]
    ((msg_type, _),) = clients[1].handle(MsgType.SHARE_LIST, body)
    assert msg_type == MsgType.ABORT
    assert "authentication" in clients[1].abort_reason


# --- the server


def step_with(server, clients, damage):
    """Finish a round, but change the UNMASK_SHARES of some clients on the way."""
    held = play_until(server, clients, MsgType.UNMASK_REQUEST)
    sent = {}
    for i, body in held.items():
        ((msg_type, reply),) = clients[i].handle(MsgType.UNMASK_REQUEST, body)
        reply = damage.get(i, lambda b: b)(reply)
        if reply is not None:
            sent = server.handle(i, msg_type, reply) or sent
    return sent


def raise_share(position, amount=1):
    """Add a number to the share at a position. It stays a number below q."""
    start = 9 + 384 * position

    def change(body):
        value = (int.from_bytes(body[start:start + 384], "big") + amount) % Q
        return body[:start] + value.to_bytes(384, "big") + body[start + 384:]
    return change


def test_a_damaged_share_ends_the_round(make_clients):
    """DS-22: five shares, one does not fit the others."""
    server, clients = honest(), make_clients()
    step_with(server, clients, {4: raise_share(1)})
    assert server.aborted is True and server.raw_sum is None
    assert "do not belong" in server.abort_reason


def test_a_damaged_share_among_exactly_three_ends_the_round(make_clients):
    """DS-22: with three shares only the range of the seed can notice it."""
    server, clients = honest(), make_clients()
    step_with(server, clients, {1: raise_share(1, 2**1000), 4: lambda b: None, 5: lambda b: None})
    assert server.state is ServerState.WAIT_UNMASK_SHARES
    server.on_timeout()
    assert server.aborted is True
    assert "seed is out of range" in server.abort_reason


def test_limit_a_small_error_in_a_seed_share_among_exactly_three_is_not_noticed(make_clients):
    """This documents a LIMIT of DS-22. The rebuilt seed is wrong but still below 2^256, and
    no public value belongs to a seed, so the sum is wrong. Nothing is disclosed by it."""
    server, clients = honest(), make_clients()
    step_with(server, clients, {1: raise_share(1), 4: lambda b: None, 5: lambda b: None})
    server.on_timeout()
    assert server.aborted is False
    assert np.mean(server.raw_sum == true_sum(clients, IDS)) < 0.01


def test_a_share_that_is_not_below_q_ends_the_round(make_clients):
    """Section 12b: rejected by the server."""
    server, clients = honest(), make_clients()
    step_with(server, clients, {2: lambda b: b[:9] + b"\xff" * 384 + b[393:]})
    assert server.aborted is True and "range" in server.abort_reason


def test_an_upload_after_the_list_is_fixed_is_discarded(make_clients):
    """Section 12b: the list is frozen, and the slow client returns to IDLE."""
    server, clients = honest(), make_clients()
    lists = play_until(server, clients, MsgType.FINGERPRINT_LIST)
    uploads = {i: clients[i].handle(MsgType.FINGERPRINT_LIST, lists[i])[0] for i in IDS}
    for i in (1, 2, 4, 5):
        assert server.handle(i, *uploads[i]) == {}
    sent = server.on_timeout()
    assert sent[3] == [(MsgType.ABORT, R + b"\x00")]
    assert {i: m[0][0] for i, m in sent.items() if i != 3} == dict.fromkeys(
        (1, 2, 4, 5), MsgType.SURVIVORS)
    assert server.handle(3, *uploads[3]) == {}
    assert set(server.received_updates) == {1, 2, 4, 5}
    assert server.state is ServerState.WAIT_SURVIVOR_SIGS
    assert clients[3].handle(*sent[3][0]) == []
    assert clients[3].state is ClientState.IDLE
    assert server.handle(3, MsgType.ABORT, R + b"\x03") == {}


def test_a_client_that_was_left_out_takes_part_in_the_next_round(make_clients):
    """Section 12b: it returns to IDLE and accepts the next round number."""
    server, clients = honest(), make_clients()
    lost = []

    def lose_one_list(client_id, msg_type, body):
        if client_id == 3 and msg_type == MsgType.FINGERPRINT_LIST:
            lost.append(1)
            return None
        return body
    first = run_round(server, clients, ROUND, tamper=lose_one_list)
    assert lost and first.completed is True and first.survivors == (1, 2, 4, 5)
    second = run_round(server, clients, ROUND + 1)
    assert second.completed is True and second.survivors == IDS
    assert np.array_equal(second.raw_sum, true_sum(clients, IDS))


@pytest.mark.parametrize("abort_first", [False, True], ids=["after its upload", "instead of it"])
def test_an_abort_after_the_fingerprints_counts_as_a_missing_client(make_clients, abort_first):
    """Section 12b: from step 4 on it does not end the round."""
    server, clients = honest(), make_clients()
    lists = play_until(server, clients, MsgType.FINGERPRINT_LIST)
    uploads = {i: clients[i].handle(MsgType.FINGERPRINT_LIST, lists[i])[0] for i in IDS}
    if not abort_first:
        server.handle(5, *uploads[5])
    assert server.handle(5, MsgType.ABORT, R + b"\x05") == {}
    assert server.aborted is False
    for i in (1, 2, 3, 4):
        server.handle(i, *uploads[i])
    assert server.survivors == ((1, 2, 3, 4) if abort_first else IDS)
    assert server.state is ServerState.WAIT_SURVIVOR_SIGS


def test_client_gone_outside_a_round_or_twice_does_nothing(make_clients):
    """Interfaces, server.py."""
    server, clients = honest(), make_clients()
    assert server.client_gone(1) == {}
    play_until(server, clients, MsgType.SURVIVORS)
    assert server.client_gone(1) == {}
    assert server.client_gone(1) == {}
    assert server.active == {2, 3, 4, 5}


def test_a_signature_for_another_list_ends_the_round_at_the_server(make_clients):
    """Interfaces, server.py: the flags must be the ones the server sent."""
    server, clients = at_survivors(make_clients)
    signature = sign_list(clients[1], (1, 1, 1, 1, 0))
    server.handle(1, SIG, R + b"\x01" + bytes((1, 1, 1, 1, 0)) + signature)
    assert server.aborted is True


@pytest.mark.parametrize("stop", [MsgType.SHARE_LIST, MsgType.SURVIVORS, MsgType.UNMASK_REQUEST])
def test_handle_never_raises_for_damaged_bodies(make_clients, stop):
    """Interfaces: no body makes a client or the server raise."""
    rng = np.random.default_rng(3)
    lengths = (0, 8, 13, 398, 1929, 1933, 3192, 3193)
    clients = make_clients(True, False)
    # One set of clients, so every short round needs a greater number.
    for number, (msg_type, length) in enumerate(itertools.product(MsgType, lengths)):
        for client in clients.values():
            client.on_timeout()
        server = honest(defence_b=False)
        play_until(server, clients, stop, number)
        body = (number.to_bytes(8, "big") + rng.bytes(length))[:length]
        assert isinstance(clients[1].handle(msg_type, body), list)
        assert isinstance(server.handle(2, msg_type, body), dict)


# --- fixed widths


def key_with_exponent(x):
    public = dh.DHPublicNumbers(pow(G, x, P), _dh_numbers())
    return dh.DHPrivateNumbers(x, public).private_key()


def test_leading_zero_bytes_in_a_secret_and_a_seed_leave_no_mask_in_the_sum(
        make_clients, monkeypatch):
    """Section 12b, step 7: 384 and 32 bytes, padded on the left with zeros."""
    x1 = new_dh_key().private_numbers().x
    pub1 = pow(G, x1, P)
    x3 = 2**270
    secret = pow(pub1, x3, P)
    while secret >> (8 * 383):  # until the first of the 384 bytes is zero
        x3 += 1
        secret = secret * pub1 % P
    keys = {1: key_with_exponent(x1), 3: key_with_exponent(x3)}
    # At ROUND_START each client makes its mask key and then its channel key, clients in order.
    queue = [key for i in IDS for key in (keys.get(i) or new_dh_key(), new_dh_key())]
    monkeypatch.setattr(client_module, "new_dh_key", lambda: queue.pop(0))
    monkeypatch.setattr(client_module, "os", type("ZeroStart", (), {
        "urandom": staticmethod(lambda n: b"\x00\x00" + os.urandom(n - 2))}))
    server, clients = honest(), make_clients()
    outcome = run_round(server, clients, ROUND, dropouts={3: UPLOAD})
    assert queue == []
    assert outcome.completed is True
    assert np.array_equal(outcome.raw_sum, true_sum(clients, (1, 2, 4, 5)))


def test_the_shares_a_client_holds_belong_to_the_secrets_of_the_senders(make_clients):
    """Section 12b, shares: three clients together could rebuild x_i and b_i."""
    clients = make_clients()
    play_until(honest(), clients, MsgType.SURVIVORS)
    held = {i: clients[i]._held for i in (1, 2, 5)}
    assert combine({i: held[i][4][384:] for i in held}, FIVE) == int.from_bytes(
        clients[4]._seed, "big")
    assert combine({i: held[i][4][:384] for i in held}, FIVE) == (
        clients[4]._dh_key.private_numbers().x)
