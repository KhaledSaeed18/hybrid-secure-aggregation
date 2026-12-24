"""Checks the client state machine (design specification, section 6; DS-1, DS-6, DS-8, DS-13).

The tests play the server by hand. The helper below holds the signing keys and the DH keys
of the clients that are not under test, so it can build every message a server could relay
and can recompute the masks of the client under test from the other side of each pair.
"""
import hashlib
import hmac
from types import SimpleNamespace

import numpy as np
import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from secagg.attack import MaliciousServer
from secagg.client import Client, ClientState
from secagg.data import default_sample
from secagg.encoding import add_mod, encode_update
from secagg.evidence import verify_evidence
from secagg.group15 import P
from secagg.identity import generate_signing_key, sign, verify
from secagg.kex import dh_public_bytes, make_advert, new_dh_key
from secagg.local import run_round
from secagg.model import compute_update, init_weights
from secagg.params import D
from secagg.roundmsg import RoundMessage, encode, parse
from secagg.server import Server
from secagg.wire import MsgType
from secagg.cohort import Cohort

FIVE = Cohort(5)  # the default number of clients

IDS = (1, 2, 3, 4, 5)
OWN = 3  # the client under test: it has two smaller and two larger ids around it
ROUND = 0x0102030405060708  # eight different bytes, so a wrong byte order shows
RATE = 0.5

IDLE = ClientState.IDLE
WAIT_KEY_LIST = ClientState.WAIT_KEY_LIST
WAIT_ROUND_MSG = ClientState.WAIT_ROUND_MSG
WAIT_FP_LIST = ClientState.WAIT_FP_LIST
WAIT_RESULT = ClientState.WAIT_RESULT

RUNNING_STATES = (WAIT_KEY_LIST, WAIT_ROUND_MSG, WAIT_FP_LIST, WAIT_RESULT)
LEGAL = {
    WAIT_KEY_LIST: MsgType.KEY_LIST,
    WAIT_ROUND_MSG: MsgType.ROUND_MSG,
    WAIT_FP_LIST: MsgType.FINGERPRINT_LIST,
    WAIT_RESULT: MsgType.RESULT,
}


# --- small helpers


def round_bytes(round_no):
    """A round number as 8 bytes, big-endian."""
    return round_no.to_bytes(8, "big")


def sample_of(client_id):
    """A repeatable random input in [0, 1] and a label."""
    return np.random.default_rng(100 + client_id).random(784), client_id


def message_bytes(round_no=ROUND, rate=RATE, weights=None, local_steps=1):
    """An encoded round message."""
    return encode(RoundMessage(
        round_no, rate, *(weights or init_weights(1)), local_steps=local_steps), FIVE)


def sha256(data):
    return hashlib.sha256(data).digest()


def only_body(replies, msg_type):
    """Checks that there is exactly one reply, of the given type, and returns its body."""
    assert [reply[0] for reply in replies] == [msg_type]
    return replies[0][1]


def abort_reply(round_no=ROUND, client_id=OWN):
    """The one reply of a client that aborts: r, id."""
    return [(MsgType.ABORT, round_bytes(round_no) + bytes([client_id]))]


def build_entry(signing_key, round_no, client_id, h, t):
    """A FINGERPRINT body from the formula of section 6, step 3."""
    fields = round_bytes(round_no) + bytes([client_id]) + h + t
    return fields + sign(signing_key, b"secagg/fp/v1" + fields)


def hash_of_keys(round_no, pubs):
    """T from the formula of section 6, step 1."""
    parts = b"".join(bytes([i]) + pubs[i] for i in IDS)
    return sha256(b"secagg/keys/v1" + round_bytes(round_no) + parts)


def expected_q(message, round_no, sample):
    """The encoded update of section 8 for a round message and a sample."""
    m = parse(message, round_no, FIVE)
    return encode_update(compute_update(
        m.W1, m.b1, m.W2, m.b2, m.learning_rate, *sample, local_steps=m.local_steps))


def expected_mask(secret, round_no, i, j, h):
    """The mask of section 7 steps 2 and 3. h is None when defence A is off."""
    info = b"secagg/mask/v1" + round_bytes(round_no) + bytes([min(i, j), max(i, j)])
    info += b"\x00" if h is None else b"\x01" + h
    # HKDF (RFC 5869) without salt: extract, then one block of expand.
    extracted = hmac.digest(bytes(32), secret, "sha256")
    key = hmac.digest(extracted, info + b"\x01", "sha256")
    encryptor = Cipher(algorithms.AES(key), modes.CTR(bytes(16))).encryptor()
    return np.frombuffer(encryptor.update(bytes(4 * D)), dtype=">u4").astype(np.uint32)


def uploaded_vector(body):
    """The D values of a MASKED_UPDATE body, after r (8 bytes) and id (1 byte)."""
    return np.frombuffer(body[9:], dtype=">u4").astype(np.uint32)


def visible(client):
    """Everything a caller can read from a client, in a form that can be compared."""
    return {
        "state": client.state,
        "last_round": client.last_round,
        "completed_rounds": client.completed_rounds,
        "uploaded": client.uploaded,
        "abort_reason": client.abort_reason,
        "defences": (client.defence_a, client.defence_b),
        "result": None if client.result is None else client.result.tobytes(),
        "encoded_update": (
            None if client.encoded_update is None else client.encoded_update.tobytes()
        ),
    }


# --- the server played by hand


class HandServer:
    """Holds the keys of all other clients and builds the messages a server would send."""

    def __init__(self, signing_keys, roster):
        self.signing_keys = signing_keys
        self.roster = roster
        self.dh_keys = {i: new_dh_key() for i in IDS}
        self.cached_adverts = {}

    def new_client(self, client_id=OWN, **switches):
        return Client(
            client_id, self.signing_keys[client_id], self.roster, sample_of(client_id), **switches
        )

    def adverts(self, round_no, real):
        """Five adverts by id: `real` ones where given, ours for the other clients."""
        for i in IDS:
            if (round_no, i) not in self.cached_adverts:
                self.cached_adverts[round_no, i] = make_advert(
                    round_no, i, self.dh_keys[i], self.signing_keys[i]
                )
        return {i: real.get(i, self.cached_adverts[round_no, i]) for i in IDS}

    def entries(self, seen, own_id=OWN):
        """Five honest fingerprint entries by id, with the client's own one in its place."""
        entries = {
            i: build_entry(self.signing_keys[i], seen.round_no, i, seen.h, seen.t) for i in IDS
        }
        entries[own_id] = seen.own_entry
        return entries

    def secret(self, j, client_pub):
        """The DH secret of client j with the client under test, 384 bytes."""
        x = self.dh_keys[j].private_numbers().x
        return pow(int.from_bytes(client_pub, "big"), x, P).to_bytes(384, "big")

    def start(self, client, round_no=ROUND, message=None):
        """Sends ROUND_START. Returns what a server knows after it, with the next bodies."""
        client_id = client.client_id
        seen = SimpleNamespace(round_no=round_no)
        replies = client.handle(MsgType.ROUND_START, round_bytes(round_no))
        seen.advert = only_body(replies, MsgType.KEY_ADVERT)
        seen.adverts = self.adverts(round_no, {client_id: seen.advert})
        seen.key_list = b"".join(seen.adverts[i] for i in IDS)
        seen.pubs = {i: seen.adverts[i][9:393] for i in IDS}
        seen.t = hash_of_keys(round_no, seen.pubs)
        seen.message = message or message_bytes(round_no)
        seen.h = sha256(seen.message)
        # Replaced by the client's real entry once it sends one.
        seen.own_entry = build_entry(
            self.signing_keys[client_id], round_no, client_id, seen.h, seen.t
        )
        return seen

    def advance(self, client, state, round_no=ROUND, message=None):
        """Drives a client honestly from IDLE to one of the running states."""
        seen = self.start(client, round_no, message)
        if state is not WAIT_KEY_LIST:
            assert client.handle(MsgType.KEY_LIST, seen.key_list) == []
        if state in (WAIT_FP_LIST, WAIT_RESULT):
            replies = client.handle(MsgType.ROUND_MSG, seen.message)
            if client.defence_b:
                seen.own_entry = only_body(replies, MsgType.FINGERPRINT)
            if client.defence_b and state is WAIT_RESULT:
                fingerprint_list = self.body(MsgType.FINGERPRINT_LIST, client, seen)
                replies = client.handle(MsgType.FINGERPRINT_LIST, fingerprint_list)
            if state is WAIT_RESULT:
                seen.upload = only_body(replies, MsgType.MASKED_UPDATE)
        assert client.state is state
        return seen

    def complete_round(self, client, round_no=ROUND):
        """Drives a client through one whole round."""
        seen = self.advance(client, WAIT_RESULT, round_no)
        assert client.handle(MsgType.RESULT, self.body(MsgType.RESULT, client, seen)) == []
        assert client.state is IDLE
        return seen

    def body(self, msg_type, client, seen):
        """A well-formed body of any type for the round in `seen`."""
        r = round_bytes(seen.round_no)
        own = bytes([client.client_id])
        if msg_type is MsgType.FINGERPRINT_LIST:
            entries = self.entries(seen, client.client_id)
            return b"".join(entries[i] for i in IDS)
        return {
            MsgType.HELLO: own,
            MsgType.ROUND_START: round_bytes(seen.round_no + 1),
            MsgType.KEY_ADVERT: seen.advert,
            MsgType.KEY_LIST: seen.key_list,
            MsgType.ROUND_MSG: seen.message,
            MsgType.FINGERPRINT: seen.own_entry,
            MsgType.MASKED_UPDATE: r + own + bytes(4 * D),
            MsgType.RESULT: r + bytes(4 * D),
            MsgType.ABORT: r + b"\x00",
            # Well-formed only in a round with dropout recovery, so never legal here.
            MsgType.SHARES: r + own + bytes(4 * 796),
            MsgType.SHARE_LIST: r + bytes(4 * 796),
            MsgType.SURVIVORS: r + b"\x01" * 5,
            MsgType.SURVIVOR_SIG: r + own + b"\x01" * 5 + bytes(384),
            MsgType.UNMASK_REQUEST: r + b"\x01" * 5 + bytes(5 * 384),
            MsgType.UNMASK_SHARES: r + own + bytes(5 * 384),
        }[msg_type]


@pytest.fixture(scope="module")
def server(signing_keys, roster):
    return HandServer(signing_keys, roster)


def run_together(server, clients, messages, round_no=ROUND):
    """Drives several clients to WAIT_RESULT in one round. Returns pubs and uploads by id.

    `messages` gives the round message for each client. Clients that are not under test
    take part only with their DH keys, so defence B needs all five clients here.
    """
    start = round_bytes(round_no)
    real = {
        i: only_body(client.handle(MsgType.ROUND_START, start), MsgType.KEY_ADVERT)
        for i, client in clients.items()
    }
    adverts = server.adverts(round_no, real)
    key_list = b"".join(adverts[i] for i in IDS)
    replies = {}
    for i, client in clients.items():
        assert client.handle(MsgType.KEY_LIST, key_list) == []
        replies[i] = client.handle(MsgType.ROUND_MSG, messages[i])
    if clients[min(clients)].defence_b:
        fingerprint_list = b"".join(only_body(replies[i], MsgType.FINGERPRINT) for i in IDS)
        for i, client in clients.items():
            replies[i] = client.handle(MsgType.FINGERPRINT_LIST, fingerprint_list)
    uploads = {i: only_body(replies[i], MsgType.MASKED_UPDATE) for i in clients}
    return {i: adverts[i][9:393] for i in IDS}, uploads


# --- construction


def test_a_new_client_is_idle_with_both_defences_on(server):
    """Section 6: both switches default to on. Interface: the starting values."""
    client = server.new_client()
    assert client.client_id == OWN
    assert visible(client) == {
        "state": IDLE,
        "last_round": -1,
        "completed_rounds": 0,
        "uploaded": False,
        "abort_reason": None,
        "defences": (True, True),
        "result": None,
        "encoded_update": None,
    }


@pytest.mark.parametrize("client_id", [0, 6])
def test_an_id_outside_1_to_5_is_refused(client_id, signing_keys, roster):
    """Section 1: the identifiers are fixed, 1 to 5."""
    with pytest.raises(ValueError):
        Client(client_id, signing_keys[1], roster, sample_of(1))


def test_a_signing_key_of_another_client_is_refused(signing_keys, roster):
    """Section 3: the public half must equal the roster entry for this id."""
    with pytest.raises(ValueError):
        Client(1, signing_keys[2], roster, sample_of(1))


def test_a_signing_key_outside_the_roster_is_refused(outsider_key, roster):
    """Section 3: the public half must equal the roster entry for this id."""
    with pytest.raises(ValueError):
        Client(1, outsider_key, roster, sample_of(1))


@pytest.mark.parametrize(
    "x, label",
    [
        (np.zeros(783), 1),
        (np.zeros((28, 28)), 1),
        (np.zeros(784, dtype=np.float32), 1),
        (np.full(784, np.nan), 1),
        (np.full(784, np.inf), 1),
        (np.zeros(784), -1),
        (np.zeros(784), 10),
    ],
    ids=["783 values", "28x28", "float32", "NaN", "infinity", "label -1", "label 10"],
)
def test_a_malformed_sample_is_refused(x, label, signing_keys, roster):
    """Interface: x is finite float64 of shape (784,) and the label is 0 to 9."""
    with pytest.raises(ValueError):
        Client(1, signing_keys[1], roster, (x, label))


@pytest.mark.parametrize(
    "bad",
    [float(np.nextafter(1.0, 2.0)), -5e-324, np.nan, np.inf, -np.inf],
    ids=["above 1", "below 0", "NaN", "infinity", "minus infinity"],
)
def test_a_sample_value_outside_0_to_1_is_refused(bad, signing_keys, roster):
    """Interface, client.py constructor (DS-15): every value of x is in [0, 1]."""
    x = np.full(784, 0.5)
    x[783] = bad
    with pytest.raises(ValueError):
        Client(1, signing_keys[1], roster, (x, 1))


@pytest.mark.parametrize("value", [0.0, 1.0])
def test_a_sample_at_either_end_of_the_range_is_accepted(value, signing_keys, roster):
    """Interface, client.py constructor: 0 and 1 are allowed values."""
    assert Client(1, signing_keys[1], roster, (np.full(784, value), 1)).state is IDLE


# --- one normal round, step by step


def test_a_round_with_defence_b_goes_through_the_documented_states(server):
    """DS-13: the message sequence and the state after every step, with B on."""
    client = server.new_client(defence_b=True)
    seen = server.start(client)
    assert client.state is WAIT_KEY_LIST
    assert client.last_round == ROUND
    assert client.handle(MsgType.KEY_LIST, seen.key_list) == []
    assert client.state is WAIT_ROUND_MSG
    replies = client.handle(MsgType.ROUND_MSG, seen.message)
    seen.own_entry = only_body(replies, MsgType.FINGERPRINT)
    assert client.state is WAIT_FP_LIST
    fingerprint_list = server.body(MsgType.FINGERPRINT_LIST, client, seen)
    replies = client.handle(MsgType.FINGERPRINT_LIST, fingerprint_list)
    only_body(replies, MsgType.MASKED_UPDATE)
    assert client.state is WAIT_RESULT
    assert client.handle(MsgType.RESULT, round_bytes(ROUND) + bytes(4 * D)) == []
    assert client.state is IDLE


def test_a_round_without_defence_b_goes_through_the_documented_states(server):
    """DS-13: with B off the upload follows the round message directly."""
    client = server.new_client(defence_b=False)
    seen = server.start(client)
    assert client.state is WAIT_KEY_LIST
    assert client.handle(MsgType.KEY_LIST, seen.key_list) == []
    assert client.state is WAIT_ROUND_MSG
    only_body(client.handle(MsgType.ROUND_MSG, seen.message), MsgType.MASKED_UPDATE)
    assert client.state is WAIT_RESULT
    assert client.uploaded is True
    assert client.handle(MsgType.RESULT, round_bytes(ROUND) + bytes(4 * D)) == []
    assert client.state is IDLE


def test_the_key_advert_is_signed_over_the_documented_bytes(server, public_keys):
    """Section 6 step 1: r, id, pub and Sign_i(label, r, i, pub)."""
    advert = server.start(server.new_client()).advert
    assert len(advert) == 777
    assert advert[:9] == round_bytes(ROUND) + bytes([OWN])
    assert verify(public_keys[OWN], b"secagg/kex/v1" + advert[:393], advert[393:])


def test_the_fingerprint_covers_the_received_bytes_and_the_key_list(server, public_keys):
    """DS-6 and section 6 step 3: h is the hash of the exact bytes, T of the key list."""
    client = server.new_client()
    seen = server.advance(client, WAIT_FP_LIST)
    fields = round_bytes(ROUND) + bytes([OWN]) + seen.h + seen.t
    assert len(seen.own_entry) == 457
    assert seen.own_entry[:73] == fields
    assert verify(public_keys[OWN], b"secagg/fp/v1" + fields, seen.own_entry[73:])


def test_the_masked_update_has_the_documented_layout(server):
    """Section 4: r (8), id (1), then D values of 4 bytes."""
    upload = server.advance(server.new_client(), WAIT_RESULT).upload
    assert len(upload) == 9 + 4 * D
    assert upload[:9] == round_bytes(ROUND) + bytes([OWN])


@pytest.mark.parametrize("defence_b", [True, False])
@pytest.mark.parametrize("defence_a", [True, False])
@pytest.mark.parametrize("client_id", [1, 3, 5])
def test_the_masked_vector_equals_an_independent_computation(
    client_id, defence_a, defence_b, server
):
    """Section 7: y = q + masks of larger ids - masks of smaller ids, modulo 2^32."""
    client = server.new_client(client_id, defence_a=defence_a, defence_b=defence_b)
    seen = server.advance(client, WAIT_RESULT)
    expected = expected_q(seen.message, ROUND, sample_of(client_id))
    for j in IDS:
        if j == client_id:
            continue
        secret = server.secret(j, seen.pubs[client_id])
        mask = expected_mask(secret, ROUND, client_id, j, seen.h if defence_a else None)
        expected = expected + mask if j > client_id else expected - mask
    assert np.array_equal(uploaded_vector(seen.upload), expected)


def test_the_encoded_update_hook_shows_the_vector_that_was_used(server):
    """Section 8: the test-only hook equals q."""
    client = server.new_client()
    seen = server.advance(client, WAIT_RESULT)
    q = expected_q(seen.message, ROUND, sample_of(OWN))
    assert np.count_nonzero(q) > 0
    assert client.encoded_update.dtype == np.uint32
    assert np.array_equal(client.encoded_update, q)


def test_the_result_is_decoded_and_counted(server):
    """Section 8: values of 2^31 and above are negative, then divide by 2^24."""
    client = server.new_client()
    server.advance(client, WAIT_RESULT)
    raw = np.zeros(D, dtype=np.uint32)
    raw[:4] = [2**24, 2**32 - 2**23, 2**31 - 1, 2**31]
    body = round_bytes(ROUND) + raw.astype(">u4").tobytes()
    assert client.handle(MsgType.RESULT, body) == []
    assert client.result.dtype == np.float64
    assert client.result.shape == (D,)
    assert list(client.result[:4]) == [1.0, -0.5, (2**31 - 1) / 2**24, -128.0]
    assert not client.result[4:].any()
    assert client.completed_rounds == 1
    assert client.state is IDLE


@pytest.mark.parametrize("defence_a", [True, False])
@pytest.mark.parametrize("defence_b", [True, False])
def test_the_uploads_of_five_clients_add_up_to_the_sum_of_their_updates(
    defence_a, defence_b, server
):
    """Section 11, honest row: all masks cancel and the sum is exact."""
    clients = {
        i: server.new_client(i, defence_a=defence_a, defence_b=defence_b) for i in IDS
    }
    message = message_bytes()
    _, uploads = run_together(server, clients, {i: message for i in IDS})
    total = sum(uploaded_vector(uploads[i]) for i in IDS)
    assert np.array_equal(total, sum(expected_q(message, ROUND, sample_of(i)) for i in IDS))


def test_a_second_round_works_and_uses_a_new_dh_value(server):
    """DS-9: DH keys are new in every round."""
    client = server.new_client()
    first = server.complete_round(client, ROUND)
    second = server.complete_round(client, ROUND + 1)
    assert client.completed_rounds == 2
    assert client.last_round == ROUND + 1
    assert first.pubs[OWN] != second.pubs[OWN]


def test_starting_a_round_resets_the_upload_attributes(server):
    """Interface: ROUND_START resets uploaded and encoded_update, and keeps the last result."""
    client = server.new_client()
    server.complete_round(client, ROUND)
    assert client.uploaded is True
    server.start(client, ROUND + 1)
    assert client.uploaded is False
    assert client.encoded_update is None
    assert client.result is not None


# --- round numbers (DS-8)


@pytest.mark.parametrize("round_no", [0, 2**64 - 1])
def test_the_smallest_and_largest_round_numbers_are_accepted(round_no, server):
    """Interface: last_round starts at -1 and a round number is 0 to 2^64 - 1."""
    client = server.new_client()
    replies = client.handle(MsgType.ROUND_START, round_bytes(round_no))
    assert only_body(replies, MsgType.KEY_ADVERT)[:8] == round_bytes(round_no)
    assert client.last_round == round_no


@pytest.mark.parametrize("refused", [ROUND, ROUND - 1, 0], ids=["repeated", "smaller", "zero"])
def test_a_round_number_that_is_not_greater_is_refused(refused, server):
    """DS-8: ABORT for the refused round, and only abort_reason changes."""
    client = server.new_client()
    server.complete_round(client, ROUND)
    before = visible(client)
    replies = client.handle(MsgType.ROUND_START, round_bytes(refused))
    assert replies == abort_reply(refused)
    assert client.abort_reason
    assert {**visible(client), "abort_reason": None} == before


@pytest.mark.parametrize("state", RUNNING_STATES)
def test_after_an_abort_the_same_round_number_is_refused(state, server):
    """DS-8: the counter moves when ROUND_START is accepted, even if the round aborts."""
    client = server.new_client()
    server.advance(client, state)
    client.on_timeout()
    assert client.last_round == ROUND
    assert client.handle(MsgType.ROUND_START, round_bytes(ROUND)) == abort_reply()
    assert client.state is IDLE


def test_after_an_abort_a_greater_round_completes(server):
    """DS-13: after an abort a greater round number is accepted."""
    client = server.new_client()
    server.advance(client, WAIT_FP_LIST)
    client.on_timeout()
    server.complete_round(client, ROUND + 1)
    assert client.completed_rounds == 1


@pytest.mark.parametrize("length", [0, 7, 9])
def test_a_malformed_round_start_is_ignored(length, server):
    """Interface: a ROUND_START that is not 8 bytes is ignored in IDLE."""
    client = server.new_client()
    before = visible(client)
    assert client.handle(MsgType.ROUND_START, b"\x01" * length) == []
    assert visible(client) == before


# --- illegal messages (DS-13)


@pytest.mark.parametrize("msg_type", [t for t in MsgType if t is not MsgType.ROUND_START])
def test_an_idle_client_ignores_everything_but_round_start(msg_type, server):
    """Interface: the bodies are valid ones of the round that has just ended."""
    client = server.new_client()
    seen = server.complete_round(client)
    before = visible(client)
    assert client.handle(msg_type, server.body(msg_type, client, seen)) == []
    assert visible(client) == before


@pytest.mark.parametrize(
    "state, msg_type",
    [
        (state, msg_type)
        for state in RUNNING_STATES
        for msg_type in MsgType
        if msg_type not in (LEGAL[state], MsgType.ABORT)
    ],
    ids=lambda value: value.name,
)
def test_an_illegal_message_aborts_the_round(state, msg_type, server):
    """DS-13: one legal type per state. The body is well-formed, so only its type is wrong."""
    client = server.new_client()
    seen = server.advance(client, state)
    had_uploaded = client.uploaded
    assert client.handle(msg_type, server.body(msg_type, client, seen)) == abort_reply()
    assert client.state is IDLE
    assert client.abort_reason
    assert client.last_round == ROUND
    assert client.uploaded is had_uploaded is (state is WAIT_RESULT)
    assert client.completed_rounds == 0
    assert client.result is None


@pytest.mark.parametrize("state", RUNNING_STATES)
def test_an_abort_from_the_server_ends_the_round_without_a_reply(state, server):
    """Interface: ABORT aborts the round and is not answered."""
    client = server.new_client()
    seen = server.advance(client, state)
    assert client.handle(MsgType.ABORT, server.body(MsgType.ABORT, client, seen)) == []
    assert client.state is IDLE
    assert client.abort_reason
    assert client.completed_rounds == 0


@pytest.mark.parametrize("same", [True, False], ids=["same message", "other message"])
def test_a_second_round_message_after_the_fingerprint_aborts_without_upload(same, server):
    """DS-6: never a second round message in one round, not even an identical one."""
    client = server.new_client()
    seen = server.advance(client, WAIT_FP_LIST)
    second = seen.message if same else message_bytes(rate=0.25)
    assert client.handle(MsgType.ROUND_MSG, second) == abort_reply()
    # The fingerprint list that would have been accepted before now changes nothing.
    fingerprint_list = server.body(MsgType.FINGERPRINT_LIST, client, seen)
    assert client.handle(MsgType.FINGERPRINT_LIST, fingerprint_list) == []
    assert client.uploaded is False
    assert client.encoded_update is None


def test_a_round_start_in_the_middle_of_a_round_does_not_move_the_counter(server):
    """DS-8 and DS-13: the greater number was not accepted, so it is still usable."""
    client = server.new_client()
    server.advance(client, WAIT_ROUND_MSG)
    assert client.handle(MsgType.ROUND_START, round_bytes(ROUND + 1)) == abort_reply()
    assert client.last_round == ROUND
    server.start(client, ROUND + 1)
    assert client.state is WAIT_KEY_LIST


@pytest.mark.parametrize("state", RUNNING_STATES)
def test_a_timeout_aborts_a_running_round(state, server):
    """DS-13: any timeout aborts the round."""
    client = server.new_client()
    server.advance(client, state)
    assert client.on_timeout() == abort_reply()
    assert client.state is IDLE
    assert client.abort_reason
    assert client.uploaded is (state is WAIT_RESULT)


def test_a_timeout_in_idle_does_nothing(server):
    """Section 2: a client waits without limit for a round to begin."""
    client = server.new_client()
    before = visible(client)
    assert client.on_timeout() == []
    assert visible(client) == before


# --- key lists that the client must refuse


def forged_advert(server, seen):
    """One bit of the last signature is wrong."""
    return seen.key_list[:-1] + bytes([seen.key_list[-1] ^ 1])


def swapped_adverts(server, seen):
    """All five adverts are there, but 1 and 2 changed places."""
    adverts = {**seen.adverts, 1: seen.adverts[2], 2: seen.adverts[1]}
    return b"".join(adverts[i] for i in IDS)


def advert_of_an_earlier_round(server, seen):
    """Client 2 has a valid advert, signed for the round before."""
    old = make_advert(seen.round_no - 1, 2, server.dh_keys[2], server.signing_keys[2])
    return b"".join({**seen.adverts, 2: old}[i] for i in IDS)


def public_value_one(server, seen):
    """Client 2 has a validly signed public value of 1."""
    fields = round_bytes(seen.round_no) + b"\x02" + (1).to_bytes(384, "big")
    advert = fields + sign(server.signing_keys[2], b"secagg/kex/v1" + fields)
    return b"".join({**seen.adverts, 2: advert}[i] for i in IDS)


def own_advert_changed(server, seen):
    """Our own position holds another DH value, validly signed with our key."""
    other = make_advert(seen.round_no, OWN, server.dh_keys[OWN], server.signing_keys[OWN])
    return b"".join({**seen.adverts, OWN: other}[i] for i in IDS)


def four_adverts(server, seen):
    """The last advert is missing."""
    return seen.key_list[:-777]


@pytest.mark.parametrize(
    "bad_list",
    [forged_advert, swapped_adverts, advert_of_an_earlier_round, public_value_one,
     own_advert_changed, four_adverts],
)
def test_a_bad_key_list_aborts_the_round(bad_list, server):
    """Section 6 step 1: any failure in the key list aborts."""
    client = server.new_client()
    seen = server.start(client)
    assert client.handle(MsgType.KEY_LIST, bad_list(server, seen)) == abort_reply()
    assert client.state is IDLE


# --- round messages that the client must refuse


def patched_message(offset, new_bytes):
    """A valid round message with some bytes replaced."""
    message = message_bytes()
    return message[:offset] + new_bytes + message[offset + len(new_bytes):]


@pytest.mark.parametrize(
    "make_message",
    [
        lambda: message_bytes(round_no=ROUND + 1),
        lambda: patched_message(0, b"X"),
        lambda: patched_message(21, bytes([1, 2, 3, 4, 6])),
        lambda: patched_message(20, bytes([4])),
        lambda: message_bytes(rate=1.5),
        lambda: message_bytes(rate=float("nan")),
        lambda: patched_message(56, np.array([np.nan], dtype=">f8").tobytes()),
        lambda: patched_message(56 + 8 * (D - 1), np.array([np.inf], dtype=">f8").tobytes()),
        lambda: message_bytes()[:-1],
        lambda: message_bytes() + b"\x00",
    ],
    ids=["wrong round", "wrong magic", "changed participant list", "changed client count",
         "learning rate 1.5", "learning rate NaN", "first weight NaN", "last weight infinite",
         "one byte short", "one byte long"],
)
@pytest.mark.parametrize("defence_b", [True, False])
def test_a_bad_round_message_aborts_the_round(make_message, defence_b, server):
    """Section 5: no fingerprint is signed and nothing is uploaded for a bad message."""
    client = server.new_client(defence_b=defence_b)
    server.advance(client, WAIT_ROUND_MSG)
    assert client.handle(MsgType.ROUND_MSG, make_message()) == abort_reply()
    assert client.state is IDLE
    assert client.uploaded is False
    assert client.encoded_update is None


@pytest.mark.parametrize("defence_b", [True, False])
def test_weights_that_would_overflow_abort_at_the_round_message_without_upload(defence_b, server):
    """DS-15: the parser refuses them, so no fingerprint is signed and nothing is uploaded."""
    huge = tuple(np.full(array.shape, 1e300) for array in init_weights(1))
    message = message_bytes(weights=huge)

    client = server.new_client(defence_b=defence_b)
    server.advance(client, WAIT_ROUND_MSG)
    assert client.handle(MsgType.ROUND_MSG, message) == abort_reply()
    assert client.state is IDLE
    assert client.uploaded is False
    assert client.encoded_update is None


# --- results that the client must refuse


@pytest.mark.parametrize(
    "body",
    [
        round_bytes(ROUND - 1) + bytes(4 * D),
        round_bytes(ROUND) + bytes(4 * D - 1),
        round_bytes(ROUND) + bytes(4 * D + 4),
        round_bytes(ROUND),
        b"",
    ],
    ids=["other round", "one byte short", "one value too many", "no values", "empty"],
)
def test_a_bad_result_aborts_and_keeps_the_last_result(body, server):
    """Interface: RESULT is r (8) and exactly D values, for the same round."""
    client = server.new_client()
    server.complete_round(client, ROUND - 1)
    old_result = client.result.copy()
    server.advance(client, WAIT_RESULT)
    assert client.handle(MsgType.RESULT, body) == abort_reply()
    assert client.state is IDLE
    assert client.completed_rounds == 1
    assert np.array_equal(client.result, old_result)


# --- defence B at the client


def test_with_defence_b_nothing_is_uploaded_before_the_fingerprint_list(server):
    """Section 6 step 3: this step finishes before step 4 starts."""
    client = server.new_client()
    server.advance(client, WAIT_FP_LIST)
    assert client.uploaded is False
    assert client.encoded_update is None


# Each function takes the honest entries by id and returns the changed ones. `sign_as` builds
# a validly signed entry, with the fields of this round unless told otherwise.


def missing_entry(entries, sign_as, seen):
    return {i: entries[i] for i in (1, 2, 3, 4)}


def trailing_byte(entries, sign_as, seen):
    return {**entries, 6: b"\x00"}


def different_h(entries, sign_as, seen):
    return {**entries, 2: sign_as(2, h=sha256(message_bytes(rate=0.0)))}


def different_t(entries, sign_as, seen):
    return {**entries, 2: sign_as(2, t=sha256(b"another key list"))}


def five_copies_of_our_own(entries, sign_as, seen):
    return {i: entries[OWN] for i in IDS}


def copy_of_another(entries, sign_as, seen):
    return {**entries, 2: entries[4]}


def swapped_order(entries, sign_as, seen):
    return {**entries, 1: entries[2], 2: entries[1]}


def earlier_round(entries, sign_as, seen):
    return {**entries, 2: sign_as(2, round_no=ROUND - 1)}


def forged_signature(entries, sign_as, seen):
    return {**entries, 5: entries[5][:-1] + bytes([entries[5][-1] ^ 1])}


def key_of_another_client(entries, sign_as, seen):
    fields = entries[2][:73]
    return {**entries, 2: fields + sign_as(2, key_of=4)[73:]}


def changed_round_field(entries, sign_as, seen):
    return {**entries, 2: round_bytes(ROUND - 1) + entries[2][8:]}


def changed_id_field(entries, sign_as, seen):
    return {**entries, 2: entries[2][:8] + b"\x04" + entries[2][9:]}


def own_entry_signed_again(entries, sign_as, seen):
    return {**entries, OWN: sign_as(OWN)}


@pytest.mark.parametrize(
    "change",
    [missing_entry, trailing_byte, different_h, different_t, five_copies_of_our_own,
     copy_of_another, swapped_order, earlier_round, forged_signature, key_of_another_client,
     changed_round_field, changed_id_field, own_entry_signed_again],
)
def test_a_bad_fingerprint_list_aborts_without_upload(change, server):
    """Section 6 step 3: any failure aborts and uploads nothing."""
    client = server.new_client()
    seen = server.advance(client, WAIT_FP_LIST)

    def sign_as(client_id, round_no=ROUND, h=seen.h, t=seen.t, key_of=None):
        key = server.signing_keys[key_of or client_id]
        return build_entry(key, round_no, client_id, h, t)

    entries = change(server.entries(seen), sign_as, seen)
    body = b"".join(entries[position] for position in sorted(entries))
    assert client.handle(MsgType.FINGERPRINT_LIST, body) == abort_reply()
    assert client.state is IDLE
    assert client.uploaded is False
    assert client.encoded_update is None


def test_an_entry_by_a_key_outside_the_roster_aborts_without_upload(server, outsider_key):
    """DS-5: only the keys of the roster count."""
    client = server.new_client()
    seen = server.advance(client, WAIT_FP_LIST)
    entries = server.entries(seen)
    entries[2] = build_entry(outsider_key, ROUND, 2, seen.h, seen.t)
    body = b"".join(entries[i] for i in IDS)
    assert client.handle(MsgType.FINGERPRINT_LIST, body) == abort_reply()
    assert client.uploaded is False


# --- defence A at the client


def mask_shared_with(server, peer_id, client_id, pubs, upload, message, defence_a):
    """What is left of an upload after removing q and the masks with the three other clients.

    We hold the DH keys of those three. The rest is the signed mask that this client used
    for `peer_id`, whose DH key is unknown to us.
    """
    rest = uploaded_vector(upload) - expected_q(message, ROUND, sample_of(client_id))
    for j in IDS:
        if j in (client_id, peer_id):
            continue
        secret = server.secret(j, pubs[client_id])
        h = sha256(message) if defence_a else None
        mask = expected_mask(secret, ROUND, client_id, j, h)
        rest = rest - mask if j > client_id else rest + mask
    return rest


def pair_sum(server, defence_a, message_2, message_4):
    """The masks that clients 2 and 4 used for each other, added as the server would."""
    clients = {i: server.new_client(i, defence_a=defence_a, defence_b=False) for i in (2, 4)}
    pubs, uploads = run_together(server, clients, {2: message_2, 4: message_4})
    share_2 = mask_shared_with(server, 4, 2, pubs, uploads[2], message_2, defence_a)
    share_4 = mask_shared_with(server, 2, 4, pubs, uploads[4], message_4, defence_a)
    assert np.count_nonzero(share_2) > 0.99 * D  # the pair really is masked
    return share_2 + share_4


def other_learning_rate():
    return message_bytes(rate=0.0)


def zeroed_first_layer():
    W1, b1, W2, b2 = init_weights(1)
    return message_bytes(weights=(np.zeros_like(W1), b1, W2, b2))


@pytest.mark.parametrize("other_message", [other_learning_rate, zeroed_first_layer])
def test_with_defence_a_different_messages_leave_masks_that_do_not_cancel(other_message, server):
    """Section 7 and DS-7: the mask key depends on the whole round message."""
    total = pair_sum(server, True, message_bytes(), other_message())
    assert np.count_nonzero(total) > 0.99 * D


def test_with_defence_a_equal_messages_leave_masks_that_cancel(server):
    """Section 7: the same secret and the same fingerprint give the same mask."""
    assert not pair_sum(server, True, message_bytes(), message_bytes()).any()


@pytest.mark.parametrize("other_message", [other_learning_rate, zeroed_first_layer])
def test_without_defence_a_masks_cancel_although_the_messages_differ(other_message, server):
    """Section 11: this is why the attack works when both defences are off."""
    assert not pair_sum(server, False, message_bytes(), other_message()).any()


# --- the switches never change (DS-1)


@pytest.mark.parametrize("defence_a", [True, False])
@pytest.mark.parametrize("defence_b", [True, False])
def test_no_message_changes_the_defence_switches(defence_a, defence_b, server):
    """DS-1: completed rounds, aborted rounds and odd bodies leave the switches as given."""
    client = server.new_client(defence_a=defence_a, defence_b=defence_b)
    seen = server.complete_round(client, ROUND)
    for number, msg_type in enumerate(MsgType, start=1):
        server.advance(client, WAIT_ROUND_MSG, ROUND + number)
        client.handle(msg_type, server.body(msg_type, client, seen))
        client.handle(msg_type, b"\x00")
        client.on_timeout()
        assert (client.defence_a, client.defence_b) == (defence_a, defence_b)
    # The behaviour is unchanged as well: B decides what follows the round message.
    seen = server.advance(client, WAIT_ROUND_MSG, ROUND + 100)
    replies = client.handle(MsgType.ROUND_MSG, seen.message)
    only_body(replies, MsgType.FINGERPRINT if defence_b else MsgType.MASKED_UPDATE)


# --- handle never raises


@pytest.mark.parametrize("state", (IDLE, *RUNNING_STATES), ids=lambda state: state.name)
def test_handle_never_raises_for_damaged_bodies(state, server):
    """Interface: handle never raises. With B on no damaged body leads to an upload."""
    rng = np.random.default_rng(list(ClientState).index(state))
    template_client = server.new_client()
    template = server.complete_round(template_client)
    allowed = {MsgType.KEY_ADVERT, MsgType.FINGERPRINT, MsgType.ABORT}
    for msg_type in MsgType:
        for damage in ("empty", "random", "random of the right length", "cut", "one byte"):
            client = server.new_client()
            seen = template if state is IDLE else server.advance(client, state)
            valid = server.body(msg_type, client, seen)
            position = int(rng.integers(len(valid)))
            body = {
                "empty": b"",
                "random": rng.bytes(int(rng.integers(1, 100))),
                "random of the right length": rng.bytes(len(valid)),
                "cut": valid[:position],
                "one byte": (
                    valid[:position] + bytes([valid[position] ^ 1]) + valid[position + 1:]
                ),
            }[damage]
            replies = client.handle(msg_type, body)
            assert isinstance(replies, list)
            assert len(replies) <= 1
            assert {reply[0] for reply in replies} <= allowed
            assert client.uploaded is (state is WAIT_RESULT)
            assert isinstance(client.state, ClientState)


# --- erasure


def held_values(value, visited=None):
    """All values reachable from a client through attributes, dicts and sequences."""
    visited = set() if visited is None else visited
    if id(value) in visited:
        return []
    visited.add(id(value))
    if isinstance(value, dict):
        children = list(value.values())
    elif isinstance(value, (list, tuple, set)):
        children = list(value)
    elif type(value).__module__.startswith("secagg."):
        children = list(getattr(value, "__dict__", {}).values())
        children += [getattr(value, name, None) for name in getattr(value, "__slots__", ())]
    else:
        children = []
    found = [value]
    for child in children:
        found += held_values(child, visited)
    return found


def round_secrets_held(server, client, seen):
    """The names of the round secrets that a client still holds."""
    secrets = {"h": seen.h, "T": seen.t, "round message": seen.message}
    for j in IDS:
        if j != OWN:
            secrets[f"public value {j}"] = seen.pubs[j]
            secrets[f"shared secret {j}"] = server.secret(j, seen.pubs[OWN])
    held = held_values(client)
    names = {name for name, secret in secrets.items() if any(
        isinstance(value, (bytes, bytearray)) and value == secret for value in held
    )}
    if any(isinstance(value, type(server.dh_keys[OWN])) for value in held):
        names.add("DH private key")
    return names


def test_a_completed_round_leaves_no_round_secret(server):
    """Section 6: DH private keys and mask keys are erased at the end of every round."""
    client = server.new_client()
    seen = server.advance(client, WAIT_FP_LIST)
    # The search does find the key while the round is running.
    assert "DH private key" in round_secrets_held(server, client, seen)
    fingerprint_list = server.body(MsgType.FINGERPRINT_LIST, client, seen)
    client.handle(MsgType.FINGERPRINT_LIST, fingerprint_list)
    client.handle(MsgType.RESULT, server.body(MsgType.RESULT, client, seen))
    assert client.completed_rounds == 1
    assert round_secrets_held(server, client, seen) == set()


@pytest.mark.parametrize("state", RUNNING_STATES)
def test_an_aborted_round_leaves_no_round_secret(state, server):
    """Section 6: on abort the client erases everything that belongs to the round."""
    client = server.new_client()
    seen = server.advance(client, state)
    client.on_timeout()
    assert round_secrets_held(server, client, seen) == set()


@pytest.mark.parametrize("state", [WAIT_FP_LIST, WAIT_RESULT])
@pytest.mark.parametrize("msg_type", [MsgType.FINGERPRINT_LIST, MsgType.RESULT])
def test_late_messages_of_an_aborted_round_are_ignored(state, msg_type, server):
    """DS-13: the messages would have been legal and valid before the abort."""
    client = server.new_client()
    seen = server.advance(client, state)
    client.on_timeout()
    before = visible(client)
    assert client.handle(msg_type, server.body(msg_type, client, seen)) == []
    assert visible(client) == before


def test_a_round_after_an_abort_uses_a_new_dh_value(server):
    """DS-9: the DH key of an aborted round is never used again."""
    client = server.new_client()
    first = server.advance(client, WAIT_RESULT)
    client.on_timeout()
    second = server.start(client, ROUND + 1)
    assert first.pubs[OWN] != second.pubs[OWN]


# --- signed round messages and evidence (design section 12a; interfaces, "server.py and client.py")


@pytest.fixture(scope="module")
def model_key():
    """The signing key of the server, generated once for this file."""
    return generate_signing_key()


def server_signature(key, round_no, t, h):
    """The server's signature from the formula of section 12a."""
    return sign(key, b"secagg/model/v1" + round_bytes(round_no) + t + h)


def waiting_signed_client(server, model_key, **switches):
    """A client with server_key that waits for ROUND_MSG, and what a server knows."""
    client = server.new_client(server_key=model_key.public_key(), **switches)
    seen = server.advance(client, WAIT_ROUND_MSG)
    seen.signature = server_signature(model_key, ROUND, seen.t, seen.h)
    return client, seen


def assert_refused(client, replies):
    """The client aborted the round and uploaded nothing."""
    assert replies == abort_reply()
    assert client.state is IDLE
    assert client.uploaded is False
    assert client.encoded_update is None
    assert client.evidence is None


@pytest.mark.parametrize("kind", ["string", "bytes", "private key"])
def test_a_server_key_that_is_no_rsa_public_key_is_refused(
    kind, signing_keys, roster, model_key
):
    """Interfaces: ValueError if server_key is not an RSA public key."""
    bad = {"string": "server", "bytes": b"server", "private key": model_key}[kind]
    with pytest.raises(ValueError):
        Client(1, signing_keys[1], roster, sample_of(1), server_key=bad)


def test_a_correctly_signed_round_message_is_accepted(server, model_key):
    """Interfaces: the signature over r, T and h verifies, so the client sends FINGERPRINT."""
    client, seen = waiting_signed_client(server, model_key)
    replies = client.handle(MsgType.ROUND_MSG, seen.message + seen.signature)
    only_body(replies, MsgType.FINGERPRINT)
    assert client.state is WAIT_FP_LIST


def test_an_unsigned_round_message_is_refused(server, model_key):
    """Interfaces: a client with server_key aborts on an unsigned message."""
    client, seen = waiting_signed_client(server, model_key)
    assert_refused(client, client.handle(MsgType.ROUND_MSG, seen.message))


def test_a_signature_with_one_bit_changed_is_refused(server, model_key):
    """Design section 12a: the signature must verify."""
    client, seen = waiting_signed_client(server, model_key)
    damaged = seen.signature[:-1] + bytes([seen.signature[-1] ^ 1])
    assert_refused(client, client.handle(MsgType.ROUND_MSG, seen.message + damaged))


def test_a_signature_by_another_key_is_refused(server, model_key, outsider_key):
    """DS-5: only the server key from the client's own disk counts."""
    client, seen = waiting_signed_client(server, model_key)
    forged = server_signature(outsider_key, ROUND, seen.t, seen.h)
    assert_refused(client, client.handle(MsgType.ROUND_MSG, seen.message + forged))


@pytest.mark.parametrize("wrong", ["round", "key list"])
def test_a_genuine_signature_for_another_run_is_refused(server, model_key, wrong):
    """Design section 12a: T and r tie the signature to this run of this round."""
    client, seen = waiting_signed_client(server, model_key)
    if wrong == "round":
        old = server_signature(model_key, ROUND - 1, seen.t, seen.h)
    else:
        other_t = hash_of_keys(ROUND, {**seen.pubs, 1: dh_public_bytes(new_dh_key())})
        old = server_signature(model_key, ROUND, other_t, seen.h)
    assert_refused(client, client.handle(MsgType.ROUND_MSG, seen.message + old))


def test_a_round_message_with_one_byte_changed_is_refused(server, model_key):
    """Design section 12a: the signature covers h of the received round message."""
    client, seen = waiting_signed_client(server, model_key)
    # The lowest byte of the last weight: the message stays well formed.
    changed = seen.message[:-1] + bytes([seen.message[-1] ^ 1])
    assert_refused(client, client.handle(MsgType.ROUND_MSG, changed + seen.signature))


def test_a_client_without_server_key_refuses_a_signed_round_message(server, model_key):
    """Interfaces: without server_key the signed message has the wrong length."""
    client = server.new_client()
    seen = server.advance(client, WAIT_ROUND_MSG)
    signature = server_signature(model_key, ROUND, seen.t, seen.h)
    replies = client.handle(MsgType.ROUND_MSG, seen.message + signature)
    assert replies == abort_reply()
    assert client.uploaded is False


def test_the_long_fingerprint_is_the_usual_one_followed_by_the_server_signature(
    server, model_key, public_keys
):
    """Design section 12a: 457 bytes of section 6, then the signature that was received."""
    client, seen = waiting_signed_client(server, model_key)
    replies = client.handle(MsgType.ROUND_MSG, seen.message + seen.signature)
    body = only_body(replies, MsgType.FINGERPRINT)
    assert len(body) == 841
    fields = round_bytes(ROUND) + bytes([OWN]) + seen.h + seen.t
    assert body[:73] == fields
    assert verify(public_keys[OWN], b"secagg/fp/v1" + fields, body[73:457])
    assert body[457:] == seen.signature


def signed_list(server, model_key, client, seen):
    """Drive the client past ROUND_MSG and return the honest list of 841-byte entries."""
    replies = client.handle(MsgType.ROUND_MSG, seen.message + seen.signature)
    seen.own_entry = only_body(replies, MsgType.FINGERPRINT)[:457]
    entries = server.entries(seen)
    return b"".join(entries[i] + seen.signature for i in IDS)


def test_an_honest_list_of_long_fingerprints_is_accepted(server, model_key):
    """Interfaces: the list has 5 x 841 bytes; the client then uploads and has no evidence."""
    client, seen = waiting_signed_client(server, model_key)
    body = signed_list(server, model_key, client, seen)
    only_body(client.handle(MsgType.FINGERPRINT_LIST, body), MsgType.MASKED_UPDATE)
    assert client.evidence is None


@pytest.mark.parametrize("wrong", ["short entries", "one byte short", "one byte long"])
def test_a_fingerprint_list_of_the_wrong_length_is_refused(server, model_key, wrong):
    """Interfaces: with server_key FINGERPRINT_LIST must be 5 x 841 bytes."""
    client, seen = waiting_signed_client(server, model_key)
    body = signed_list(server, model_key, client, seen)
    if wrong == "short entries":
        body = b"".join(body[k * 841 : k * 841 + 457] for k in range(5))
    elif wrong == "one byte short":
        body = body[:-1]
    else:
        body = body + bytes(1)
    assert_refused(client, client.handle(MsgType.FINGERPRINT_LIST, body))


# --- whole signed rounds


def signed_clients(signing_keys, roster, model_key, **switches):
    """Five clients that hold the public key of the server."""
    return {
        i: Client(
            i,
            signing_keys[i],
            roster,
            default_sample(i),
            server_key=model_key.public_key(),
            **switches,
        )
        for i in IDS
    }


def honest_signing_server(model_key, **options):
    return Server(init_weights(3), 0.1, signing_key=model_key, **options)


def attacking_server(model_key, variant="suppression"):
    return MaliciousServer(init_weights(3), 0.1, 1, variant=variant, signing_key=model_key)


def assert_stopped_before_upload(outcome, clients):
    """No sum, and no client uploaded anything."""
    assert outcome.completed is False
    assert outcome.uploads == {}
    assert outcome.aborted_clients == set(IDS)
    assert not any(client.uploaded for client in clients.values())


def assert_holds_evidence(client, round_no, model_key, roster):
    """The client's record is accepted and begins with the client's own statement."""
    record = client.evidence
    assert record is not None
    assert verify_evidence(record, model_key.public_key(), roster) is True
    assert record.round_no == round_no
    assert record.first.client_id == client.client_id
    assert record.first.h != record.second.h


@pytest.mark.parametrize("defence_b", [True, False])
def test_an_honest_signed_round_gives_the_true_sum_and_no_evidence(
    signing_keys, roster, model_key, defence_b
):
    """Design section 12a: the extension changes nothing else; with B off it still works."""
    server = honest_signing_server(model_key, expect_fingerprints=defence_b)
    clients = signed_clients(signing_keys, roster, model_key, defence_b=defence_b)
    outcome = run_round(server, clients, 1)
    assert outcome.completed is True
    expected = add_mod([clients[i].encoded_update for i in IDS])
    assert np.array_equal(outcome.raw_sum, expected)
    assert [clients[i].evidence for i in IDS] == [None] * 5


def test_signed_clients_refuse_the_message_of_a_server_with_another_key(
    signing_keys, roster, model_key, outsider_key
):
    """Design section 12a: every client aborts and nothing is uploaded."""
    server = honest_signing_server(outsider_key)
    clients = signed_clients(signing_keys, roster, model_key)
    assert_stopped_before_upload(run_round(server, clients, 1), clients)


@pytest.mark.parametrize("variant", ["suppression", "learning_rate"])
def test_every_client_holds_evidence_after_the_attack(
    signing_keys, roster, model_key, variant
):
    """Design section 12a: defence B stops the round and each client can prove why."""
    server = attacking_server(model_key, variant)
    clients = signed_clients(signing_keys, roster, model_key)
    outcome = run_round(server, clients, 1)
    assert_stopped_before_upload(outcome, clients)
    for client in clients.values():
        assert_holds_evidence(client, 1, model_key, roster)


def test_damaged_server_signatures_lose_evidence_but_never_cause_an_upload(
    signing_keys, roster, model_key
):
    """DS-16: the upload decision is that of defence B, with or without evidence."""
    server = attacking_server(model_key)
    clients = signed_clients(signing_keys, roster, model_key)

    def damage(client_id, msg_type, body):
        if msg_type != MsgType.FINGERPRINT_LIST:
            return body
        # The last byte of an entry belongs to its server signature. Clients 2 to 5 differ
        # only from client 1; client 1 differs from all, so it still has another entry.
        entry = 2 if client_id == 1 else 1
        at = entry * 841 - 1
        return body[:at] + bytes([body[at] ^ 1]) + body[at + 1 :]

    outcome = run_round(server, clients, 1, tamper=damage)
    assert_stopped_before_upload(outcome, clients)
    assert_holds_evidence(clients[1], 1, model_key, roster)
    assert clients[1].evidence.second.client_id == 3
    assert [clients[i].evidence for i in (2, 3, 4, 5)] == [None] * 4


def test_a_damaged_server_signature_in_the_list_does_not_stop_an_honest_round(
    signing_keys, roster, model_key
):
    """DS-16: finding evidence or not changes no decision."""
    server = honest_signing_server(model_key)
    clients = signed_clients(signing_keys, roster, model_key)

    def damage(client_id, msg_type, body):
        if msg_type != MsgType.FINGERPRINT_LIST:
            return body
        at = (2 if client_id == 1 else 1) * 841 - 1
        return body[:at] + bytes([body[at] ^ 1]) + body[at + 1 :]

    outcome = run_round(server, clients, 1, tamper=damage)
    assert outcome.completed is True
    assert [clients[i].evidence for i in IDS] == [None] * 5


def test_an_attacked_round_after_an_honest_one_leaves_evidence(
    signing_keys, roster, model_key
):
    """Interfaces: evidence is that of the current or most recent round."""
    clients = signed_clients(signing_keys, roster, model_key)
    first = run_round(honest_signing_server(model_key), clients, 1)
    assert first.completed is True
    assert [clients[i].evidence for i in IDS] == [None] * 5
    second = run_round(attacking_server(model_key), clients, 2)
    assert second.completed is False
    for client in clients.values():
        assert_holds_evidence(client, 2, model_key, roster)


def test_evidence_is_cleared_when_the_next_round_starts(signing_keys, roster, model_key):
    """Interfaces: kept after the abort, set to None when a round starts."""
    clients = signed_clients(signing_keys, roster, model_key)
    run_round(attacking_server(model_key), clients, 1)
    client = clients[2]
    assert client.state is IDLE
    assert client.evidence is not None
    only_body(client.handle(MsgType.ROUND_START, round_bytes(2)), MsgType.KEY_ADVERT)
    assert client.evidence is None
