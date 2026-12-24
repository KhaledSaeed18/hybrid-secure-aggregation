"""Checks the honest server by hand (interfaces, server.py; design specification, section 6).

The server does not verify signatures, so the bodies here carry random bytes where a
client would put public values, hashes and signatures. No client is needed.
"""
import hashlib

import numpy as np
import pytest

from secagg.attack import MaliciousServer
from secagg.encoding import add_mod, decode_sum
from secagg.evidence import verify_model
from secagg.identity import generate_signing_key
from secagg.kex import key_list_hash
from secagg.model import flatten, init_weights
from secagg.roundmsg import RoundMessage, encode, parse
from secagg.server import Server, ServerState
from secagg.wire import MsgType, vector_to_bytes
from secagg.cohort import Cohort

FIVE = Cohort(5)  # the default number of clients

D = 25_450
IDS = (1, 2, 3, 4, 5)
ROUND = 7
LEARNING_RATE = 0.1
ADVERT_BYTES = 777
FINGERPRINT_BYTES = 457
UPDATE_BYTES = 9 + 4 * D
ARRIVAL_ORDER = (3, 1, 5, 2, 4)  # not the id order, so the server has to sort


def header(round_no, client_id):
    return round_no.to_bytes(8, "big") + bytes([client_id])


def advert(client_id, round_no=ROUND):
    filler = np.random.default_rng(100 + client_id).bytes(ADVERT_BYTES - 9)
    return header(round_no, client_id) + filler


def fingerprint_entry(client_id, round_no=ROUND):
    filler = np.random.default_rng(200 + client_id).bytes(FINGERPRINT_BYTES - 9)
    return header(round_no, client_id) + filler


def vector(client_id):
    rng = np.random.default_rng(300 + client_id)
    return rng.integers(0, 2**32, size=D, dtype=np.uint32)


def masked(client_id, round_no=ROUND):
    return header(round_no, client_id) + vector_to_bytes(vector(client_id))


# The state the server is in, the message type it expects there, and how to build one.
STEPS = {
    "adverts": (ServerState.WAIT_ADVERTS, MsgType.KEY_ADVERT, advert),
    "fingerprints": (ServerState.WAIT_FINGERPRINTS, MsgType.FINGERPRINT, fingerprint_entry),
    "updates": (ServerState.WAIT_UPDATES, MsgType.MASKED_UPDATE, masked),
}


def make_server(**options):
    return Server(init_weights(1), LEARNING_RATE, **options)


def send_all(server, msg_type, build):
    """Send one message from each client; return the answer to the last one."""
    for client_id in ARRIVAL_ORDER[:-1]:
        assert server.handle(client_id, msg_type, build(client_id)) == {}
    last = ARRIVAL_ORDER[-1]
    return server.handle(last, msg_type, build(last))


def server_at(step):
    """A server that has started a round and waits for the messages of `step`."""
    server = make_server()
    server.start_round(ROUND)
    for name, (_, msg_type, build) in STEPS.items():
        if name == step:
            break
        send_all(server, msg_type, build)
    assert server.state == STEPS[step][0]
    return server


def assert_aborted(server, sent, round_no=ROUND):
    """The server told all five clients and holds no sum."""
    body = round_no.to_bytes(8, "big") + b"\x00"
    assert sent == {client_id: [(MsgType.ABORT, body)] for client_id in IDS}
    assert server.aborted is True
    assert server.raw_sum is None
    assert server.state == ServerState.IDLE


def test_a_new_server_is_idle():
    """server.py: no round is running before start_round."""
    server = make_server()
    assert server.state == ServerState.IDLE
    assert server.raw_sum is None


def test_start_round_sends_round_start_to_all_five_clients():
    """server.py: start_round returns ROUND_START with the 8-byte round number."""
    server = make_server()
    sent = server.start_round(ROUND)
    body = ROUND.to_bytes(8, "big")
    assert sent == {client_id: [(MsgType.ROUND_START, body)] for client_id in IDS}
    assert server.state == ServerState.WAIT_ADVERTS
    assert server.round_no == ROUND


def test_a_round_cannot_start_while_one_is_running():
    """server.py: start_round needs the state IDLE."""
    server = make_server()
    server.start_round(ROUND)
    with pytest.raises(ValueError):
        server.start_round(ROUND + 1)


@pytest.mark.parametrize("round_no", [-1, 2**64])
def test_a_round_number_that_does_not_fit_8_bytes_is_rejected(round_no):
    """server.py: start_round needs a valid round number."""
    with pytest.raises(ValueError):
        make_server().start_round(round_no)


def test_the_server_keeps_its_own_copy_of_the_weights():
    """server.py: the server keeps its own copies of the weights."""
    weights = init_weights(1)
    before = flatten(*weights)
    server = Server(weights, LEARNING_RATE)
    for array in weights:
        array += 1.0
    assert np.array_equal(flatten(*server.weights), before)


def test_five_adverts_give_every_client_the_key_list_and_then_the_round_message():
    """server.py table, WAIT_ADVERTS: KEY_LIST in id order byte for byte, then ROUND_MSG."""
    server = make_server()
    server.start_round(ROUND)
    sent = send_all(server, MsgType.KEY_ADVERT, advert)
    key_list = b"".join(advert(client_id) for client_id in IDS)
    assert set(sent) == set(IDS)
    for client_id in IDS:
        assert sent[client_id] == [
            (MsgType.KEY_LIST, key_list),
            (MsgType.ROUND_MSG, server.round_message_for(client_id)),
        ]


def test_the_honest_round_message_is_the_same_for_all_clients():
    """server.py: the honest server returns the same bytes for everyone."""
    server = make_server()
    server.start_round(ROUND)
    expected = encode(RoundMessage(ROUND, LEARNING_RATE, *init_weights(1), local_steps=1), FIVE)
    for client_id in IDS:
        assert server.round_message_for(client_id) == expected


def test_the_honest_round_message_parses_with_the_values_of_the_server():
    """Design section 5: the round message holds the round, learning rate and weights."""
    server = make_server()
    server.start_round(ROUND)
    message = parse(server.round_message_for(1), ROUND, FIVE)
    assert message.learning_rate == LEARNING_RATE
    parsed = flatten(message.W1, message.b1, message.W2, message.b2)
    assert np.array_equal(parsed, flatten(*init_weights(1)))


def test_five_fingerprints_give_every_client_the_fingerprint_list():
    """server.py table, WAIT_FINGERPRINTS: FINGERPRINT_LIST holds the bodies in id order."""
    server = server_at("fingerprints")
    sent = send_all(server, MsgType.FINGERPRINT, fingerprint_entry)
    body = b"".join(fingerprint_entry(client_id) for client_id in IDS)
    assert sent == {client_id: [(MsgType.FINGERPRINT_LIST, body)] for client_id in IDS}
    assert server.state == ServerState.WAIT_UPDATES


def test_without_defence_b_the_server_goes_straight_to_waiting_for_updates():
    """server.py: with expect_fingerprints False there is no fingerprint step."""
    server = make_server(expect_fingerprints=False)
    server.start_round(ROUND)
    send_all(server, MsgType.KEY_ADVERT, advert)
    assert server.state == ServerState.WAIT_UPDATES
    send_all(server, MsgType.MASKED_UPDATE, masked)
    assert server.raw_sum is not None


def test_the_raw_sum_is_the_modular_sum_of_the_five_updates():
    """Design section 6 step 5: the server adds the five vectors modulo 2^32."""
    server = server_at("updates")
    send_all(server, MsgType.MASKED_UPDATE, masked)
    assert np.array_equal(server.raw_sum, add_mod([vector(i) for i in IDS]))
    assert server.raw_sum.dtype == np.uint32
    assert server.aborted is False
    assert server.state == ServerState.IDLE


def test_the_result_message_carries_the_round_and_the_raw_sum():
    """Design section 4: RESULT is r followed by the raw sum, sent to all five."""
    server = server_at("updates")
    sent = send_all(server, MsgType.MASKED_UPDATE, masked)
    total = add_mod([vector(i) for i in IDS])
    body = ROUND.to_bytes(8, "big") + vector_to_bytes(total)
    assert sent == {client_id: [(MsgType.RESULT, body)] for client_id in IDS}


def test_the_received_updates_are_kept_by_client_id():
    """server.py: received_updates maps each id to its masked vector."""
    server = server_at("updates")
    send_all(server, MsgType.MASKED_UPDATE, masked)
    assert set(server.received_updates) == set(IDS)
    for client_id in IDS:
        assert np.array_equal(server.received_updates[client_id], vector(client_id))


def test_the_decoded_sum_is_the_decoding_of_the_raw_sum():
    """server.py: decoded_sum returns decode_sum(raw_sum)."""
    server = server_at("updates")
    send_all(server, MsgType.MASKED_UPDATE, masked)
    assert np.array_equal(server.decoded_sum(), decode_sum(server.raw_sum))


def test_apply_result_moves_the_weights_by_the_average_update():
    """server.py: apply_result adds decoded_sum() / 5 to the weights."""
    server = server_at("updates")
    send_all(server, MsgType.MASKED_UPDATE, masked)
    before = flatten(*server.weights)
    server.apply_result()
    expected = before + server.decoded_sum() / 5
    assert np.allclose(flatten(*server.weights), expected, rtol=0, atol=1e-12)


@pytest.mark.parametrize("method", ["decoded_sum", "apply_result"])
def test_without_a_sum_there_is_nothing_to_decode_or_apply(method):
    """server.py: ValueError if there is no sum."""
    server = make_server()
    with pytest.raises(ValueError):
        getattr(server, method)()


def test_starting_a_new_round_clears_the_old_sum_and_updates():
    """server.py: start_round clears raw_sum, aborted and received_updates."""
    server = server_at("updates")
    send_all(server, MsgType.MASKED_UPDATE, masked)
    server.start_round(ROUND + 1)
    assert server.raw_sum is None
    assert server.aborted is False
    assert server.received_updates == {}


def wrong_length_short(server, msg_type, build):
    return server.handle(1, msg_type, build(1)[:-1])


def wrong_length_long(server, msg_type, build):
    return server.handle(1, msg_type, build(1) + b"\x00")


def later_round_field(server, msg_type, build):
    return server.handle(1, msg_type, build(1, round_no=ROUND + 1))


def id_field_of_another_client(server, msg_type, build):
    return server.handle(1, msg_type, build(2))


def second_message_from_the_same_client(server, msg_type, build):
    assert server.handle(1, msg_type, build(1)) == {}
    return server.handle(1, msg_type, build(1))


def message_type_of_another_state(server, msg_type, build):
    other = MsgType.MASKED_UPDATE if msg_type == MsgType.KEY_ADVERT else MsgType.KEY_ADVERT
    other_build = masked if other == MsgType.MASKED_UPDATE else advert
    return server.handle(1, other, other_build(1))


def abort_from_a_client(server, msg_type, build):
    return server.handle(1, MsgType.ABORT, header(ROUND, 1))


def timeout(server, msg_type, build):
    return server.on_timeout()


ABORT_CASES = [
    wrong_length_short,
    wrong_length_long,
    later_round_field,
    id_field_of_another_client,
    second_message_from_the_same_client,
    message_type_of_another_state,
    abort_from_a_client,
    timeout,
]


@pytest.mark.parametrize("step", list(STEPS))
@pytest.mark.parametrize("case", ABORT_CASES, ids=lambda case: case.__name__)
def test_a_bad_event_aborts_the_round_for_all_five_clients(step, case):
    """server.py: a failed check, ABORT, wrong message or timeout aborts the round."""
    server = server_at(step)
    _, msg_type, build = STEPS[step]
    sent = case(server, msg_type, build)
    assert_aborted(server, sent)


@pytest.mark.parametrize("client_id", [0, 6])
def test_a_message_from_an_unknown_client_id_is_ignored(client_id):
    """server.py: a message from another client id is ignored."""
    server = server_at("adverts")
    assert server.handle(client_id, MsgType.ABORT, b"") == {}
    assert server.state == ServerState.WAIT_ADVERTS


@pytest.mark.parametrize("msg_type", list(MsgType))
def test_every_message_is_ignored_while_idle(msg_type):
    """server.py: while IDLE every message is ignored."""
    server = make_server()
    for body in (b"", header(ROUND, 1), advert(1)):
        assert server.handle(1, msg_type, body) == {}
    assert server.state == ServerState.IDLE
    assert server.aborted is False


def test_a_timeout_while_idle_does_nothing():
    """server.py: on_timeout in IDLE returns {}."""
    server = make_server()
    assert server.on_timeout() == {}
    assert server.aborted is False


@pytest.mark.parametrize("step", ["idle", *STEPS])
def test_handle_never_raises_on_random_bodies(step):
    """server.py: handle never raises for any client id 1..5, MsgType and bytes."""
    rng = np.random.default_rng(12)
    lengths = (0, 1, 8, 9, 100, FINGERPRINT_BYTES, ADVERT_BYTES, UPDATE_BYTES)
    for msg_type in MsgType:
        for length in lengths:
            server = make_server() if step == "idle" else server_at(step)
            client_id = int(rng.integers(1, 6))
            sent = server.handle(client_id, msg_type, rng.bytes(length))
            assert isinstance(sent, dict)
            # The same length with a correct round and id reaches the later checks.
            body = (header(ROUND, client_id) + rng.bytes(length))[:length]
            assert isinstance(server.handle(client_id, msg_type, body), dict)


# --- late frames (interfaces, server.py)

# The four message types a client sends, and how to build one for a given round.
CLIENT_MESSAGES = {
    MsgType.KEY_ADVERT: advert,
    MsgType.FINGERPRINT: fingerprint_entry,
    MsgType.MASKED_UPDATE: masked,
    MsgType.ABORT: lambda client_id, round_no: header(round_no, client_id),
}


@pytest.mark.parametrize("msg_type", list(CLIENT_MESSAGES), ids=lambda t: t.name)
@pytest.mark.parametrize("step", list(STEPS))
def test_a_message_of_an_earlier_round_is_ignored(step, msg_type):
    """Interface, "Late frames": it returns {} and does not disturb the round."""
    server = server_at(step)
    state = server.state
    received = set(server.received_updates)
    for client_id in IDS:
        body = CLIENT_MESSAGES[msg_type](client_id, round_no=ROUND - 1)
        assert server.handle(client_id, msg_type, body) == {}
    assert server.state == state
    assert server.aborted is False
    assert set(server.received_updates) == received


@pytest.mark.parametrize("msg_type", list(CLIENT_MESSAGES), ids=lambda t: t.name)
def test_an_earlier_round_number_alone_is_enough_to_be_late(msg_type):
    """Interface, "Late frames": a body of 8 bytes already holds the round field."""
    server = server_at("adverts")
    assert server.handle(1, msg_type, (ROUND - 1).to_bytes(8, "big")) == {}
    assert server.state == ServerState.WAIT_ADVERTS
    assert server.aborted is False


@pytest.mark.parametrize("msg_type", list(CLIENT_MESSAGES), ids=lambda t: t.name)
@pytest.mark.parametrize("step", list(STEPS))
def test_a_round_completes_normally_after_late_frames(step, msg_type):
    """Interface, "Late frames": what was collected before and after them stays as it was."""
    server = server_at(step)
    _, step_type, build = STEPS[step]
    first, others = ARRIVAL_ORDER[0], ARRIVAL_ORDER[1:]
    assert server.handle(first, step_type, build(first)) == {}
    for client_id in IDS:
        late = CLIENT_MESSAGES[msg_type](client_id, round_no=ROUND - 1)
        assert server.handle(client_id, msg_type, late) == {}
    for client_id in others:
        sent = server.handle(client_id, step_type, build(client_id))

    if step != "updates":
        # The list that is relayed holds the five genuine bodies.
        assert sent[1][0][1] == b"".join(build(client_id) for client_id in IDS)
        names = list(STEPS)
        for name in names[names.index(step) + 1:]:
            send_all(server, STEPS[name][1], STEPS[name][2])
    assert server.aborted is False
    assert server.state == ServerState.IDLE
    assert np.array_equal(server.raw_sum, add_mod([vector(i) for i in IDS]))


@pytest.mark.parametrize("msg_type", list(CLIENT_MESSAGES), ids=lambda t: t.name)
@pytest.mark.parametrize("step", list(STEPS))
def test_a_message_of_a_later_round_aborts_the_round(step, msg_type):
    """Interface, "Late frames": a greater round field is a failed check."""
    server = server_at(step)
    body = CLIENT_MESSAGES[msg_type](1, round_no=ROUND + 1)
    assert_aborted(server, server.handle(1, msg_type, body))


@pytest.mark.parametrize("length", [0, 7])
@pytest.mark.parametrize("msg_type", list(CLIENT_MESSAGES), ids=lambda t: t.name)
@pytest.mark.parametrize("step", list(STEPS))
def test_a_body_shorter_than_a_round_number_aborts_the_round(step, msg_type, length):
    """Interface, "Late frames": under 8 bytes there is no round field."""
    server = server_at(step)
    body = (ROUND - 1).to_bytes(8, "big")[:length]
    assert_aborted(server, server.handle(1, msg_type, body))


# --- signed round messages (design section 12a; interfaces, "server.py and client.py")

SIGNED_ROUNDMSG_BYTES = 204_040
ROUNDMSG_BYTES = 203_656
SIGNED_FINGERPRINT_BYTES = 841


@pytest.fixture(scope="module")
def server_signing_key():
    """One signing key for the server, generated once for this file."""
    return generate_signing_key()


def signed_entry(client_id):
    """A FINGERPRINT body of 841 bytes: the server does not look inside."""
    filler = np.random.default_rng(400 + client_id).bytes(SIGNED_FINGERPRINT_BYTES - 9)
    return header(ROUND, client_id) + filler


def round_messages(server):
    """Start a round, send the five adverts, return the ROUND_MSG body of each client."""
    server.start_round(ROUND)
    sent = send_all(server, MsgType.KEY_ADVERT, advert)
    assert [sent[c][1][0] for c in IDS] == [MsgType.ROUND_MSG] * 5
    return {client_id: sent[client_id][1][1] for client_id in IDS}


def signed_by_server(body, public_key):
    """Whether the last 384 bytes sign the rest of a ROUND_MSG body for this key list."""
    t = key_list_hash(ROUND, {c: advert(c)[9:393] for c in IDS}, FIVE)
    h = hashlib.sha256(body[:-384]).digest()
    return verify_model(ROUND, t, h, body[-384:], public_key)


def test_without_a_signing_key_the_round_message_is_not_signed():
    """Interfaces: a Server without signing_key behaves as before."""
    server = make_server()
    bodies = round_messages(server)
    for client_id in IDS:
        assert len(bodies[client_id]) == ROUNDMSG_BYTES
        assert bodies[client_id] == server.round_message_for(client_id)


@pytest.mark.parametrize("expect_fingerprints", [True, False])
def test_a_signing_server_appends_its_signature_to_the_round_message(
    server_signing_key, expect_fingerprints
):
    """Design section 12a: the message of client c, then the signature over r, T and h."""
    server = make_server(signing_key=server_signing_key, expect_fingerprints=expect_fingerprints)
    bodies = round_messages(server)
    for client_id in IDS:
        body = bodies[client_id]
        assert len(body) == SIGNED_ROUNDMSG_BYTES
        assert body[:ROUNDMSG_BYTES] == server.round_message_for(client_id)
        assert signed_by_server(body, server_signing_key.public_key())


def test_a_signing_server_relays_the_long_fingerprints_in_id_order(server_signing_key):
    """Interfaces: 841-byte bodies are relayed unchanged as a list of 4205 bytes."""
    server = make_server(signing_key=server_signing_key)
    round_messages(server)
    sent = send_all(server, MsgType.FINGERPRINT, signed_entry)
    body = b"".join(signed_entry(client_id) for client_id in IDS)
    assert len(body) == 4205
    assert sent == {client_id: [(MsgType.FINGERPRINT_LIST, body)] for client_id in IDS}
    assert server.state == ServerState.WAIT_UPDATES


def test_a_signing_server_aborts_on_a_short_fingerprint(server_signing_key):
    """Interfaces: with signing_key a 457-byte FINGERPRINT is a failed check."""
    server = make_server(signing_key=server_signing_key)
    round_messages(server)
    assert_aborted(server, server.handle(1, MsgType.FINGERPRINT, fingerprint_entry(1)))


def test_a_server_without_a_signing_key_aborts_on_a_long_fingerprint():
    """Interfaces: without signing_key a FINGERPRINT has 457 bytes."""
    server = server_at("fingerprints")
    assert_aborted(server, server.handle(1, MsgType.FINGERPRINT, signed_entry(1)))


def test_a_malicious_server_signs_each_of_its_different_messages(server_signing_key):
    """Interfaces: MaliciousServer inherits the signing."""
    server = MaliciousServer(
        init_weights(1), LEARNING_RATE, 1, signing_key=server_signing_key
    )
    bodies = round_messages(server)
    assert bodies[1][:ROUNDMSG_BYTES] != bodies[2][:ROUNDMSG_BYTES]
    for client_id in (1, 2):
        assert len(bodies[client_id]) == SIGNED_ROUNDMSG_BYTES
        assert signed_by_server(bodies[client_id], server_signing_key.public_key())
