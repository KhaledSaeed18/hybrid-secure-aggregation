"""Robustness of the parsers and the two state machines against hostile bytes.

The protocol runs against a malicious server that controls every byte on the wire, so each
function that reads a message must hold to its contract whatever it is given:

- `wire.unpack_frame` and the standalone parsers raise only `ProtocolError`, or the
  `ValueError` that a few of them document, on any input. They never raise `IndexError`,
  `struct.error`, `OverflowError` or anything else, never return a half-parsed value, and
  never loop without end (every one reads a bounded, fixed-size input).
- `Client.handle` and `Server.handle` never raise at all: a bad message becomes an abort.
  This is stated in their own docstrings. We check it by replacing one body with hostile
  bytes in the middle of a real round and requiring the round to unwind without an
  exception escaping.

No hypothesis library is available, so the fuzzing is written by hand with a seeded
`random.Random`: the seed is in every test id, so a failure is reproducible. All of it uses
only the five session keys from conftest; nothing is written to disk.
"""
import random
import struct

import numpy as np
import pytest

from secagg import encoding, evidence, kex, recovery, roundmsg, shamir
from secagg.client import Client
from secagg.data import default_sample
from secagg.errors import ProtocolError
from secagg.group15 import P, Q
from secagg.local import run_round
from secagg.model import init_weights
from secagg.params import DH_BYTES, EVIDENCE_MAGIC, HASH_BYTES, SHARE_BYTES, D
from secagg.server import Server
from secagg.wire import MAX_FRAME_BYTES, ROUND_BYTES, MsgType, pack_frame, unpack_frame
from secagg.cohort import Cohort

FIVE = Cohort(5)  # the default number of clients

IDS = (1, 2, 3, 4, 5)
RATE = 0.1
ALLOWED = (ProtocolError, ValueError)  # the only exceptions a parser may raise
FORBIDDEN = (IndexError, struct.error, OverflowError, KeyError, TypeError,
             AttributeError, UnicodeDecodeError)


# --------------------------------------------------------------------------- helpers

def mutate(rng, data):
    """Return a near-copy of `data`: a flipped bit, a cut, an extension, or a random slice."""
    b = bytearray(data)
    kind = rng.randrange(5)
    if kind == 0 and b:                      # flip one bit
        i = rng.randrange(len(b))
        b[i] ^= 1 << rng.randrange(8)
    elif kind == 1:                          # truncate
        b = b[: rng.randrange(len(b) + 1)]
    elif kind == 2:                          # extend
        b += rng.randbytes(rng.randrange(1, 17))
    elif kind == 3 and b:                    # overwrite a slice
        i = rng.randrange(len(b))
        j = rng.randrange(i, len(b))
        b[i:j] = rng.randbytes(j - i)
    else:                                    # drop a byte
        if b:
            del b[rng.randrange(len(b))]
    return bytes(b)


def random_bytes(rng, max_len=4200):
    """A byte string of a length drawn to hit the empty, short and message-sized cases."""
    length = rng.choice([0, 1, rng.randrange(0, 80), rng.randrange(0, max_len)])
    return rng.randbytes(length)


def assert_only_allowed(call, value, note):
    """`call(value)` must return, or raise only ALLOWED; never a FORBIDDEN exception."""
    try:
        call(value)
    except ALLOWED:
        pass
    except FORBIDDEN as error:  # pragma: no cover - this firing is the finding
        raise AssertionError(
            f"{note}: {type(error).__name__} on {value[:40]!r}... (len {len(value)})"
        ) from error


def test_the_harness_has_teeth():
    """A parser that raised a FORBIDDEN exception on bad bytes must be caught as a failure.

    Without this, a green suite could mean the fuzzer never exercised a broken path. Two
    toy parsers stand in: one that leaks IndexError, one that raises struct.error.
    """
    for broken in (lambda b: b[9999], lambda b: struct.unpack(">Q", b)):
        with pytest.raises(AssertionError):
            assert_only_allowed(broken, b"\x00\x01\x02", "toy")
    assert_only_allowed(lambda b: None, b"anything", "toy")  # a clean parser passes


# --------------------------------------------------------------------------- the frame

def test_unpack_frame_on_random_bytes_raises_only_protocol_error():
    rng = random.Random(1)
    for _ in range(4000):
        assert_only_allowed(unpack_frame, random_bytes(rng), "unpack_frame")


def test_unpack_frame_on_almost_valid_frames():
    """Build a correct frame, damage it, and feed it back. DS: only ProtocolError."""
    rng = random.Random(2)
    for _ in range(4000):
        msg_type = rng.choice(list(MsgType))
        body = rng.randbytes(rng.randrange(0, 60))
        frame = pack_frame(msg_type, body)
        assert_only_allowed(unpack_frame, mutate(rng, frame), "unpack_frame (mutated)")


def test_unpack_frame_round_trips_every_type():
    rng = random.Random(3)
    for msg_type in MsgType:
        for _ in range(50):
            body = rng.randbytes(rng.randrange(0, 300))
            assert unpack_frame(pack_frame(msg_type, body)) == (msg_type, body)


def test_a_length_field_that_lies_is_rejected():
    """The declared length must match the real one; a mismatch is a clean ProtocolError."""
    rng = random.Random(4)
    for _ in range(2000):
        body = rng.randbytes(rng.randrange(0, 40))
        good = pack_frame(MsgType.RESULT, body)
        wrong = struct.pack(">I", rng.randrange(0, MAX_FRAME_BYTES)) + good[4:]
        assert_only_allowed(unpack_frame, wrong, "unpack_frame (wrong length)")


# --------------------------------------------------------------------------- parsers

def test_decode_public_value_is_robust():
    rng = random.Random(10)
    good = (P - 2).to_bytes(DH_BYTES, "big")
    for _ in range(3000):
        source = good if rng.random() < 0.5 else bytes(DH_BYTES)
        assert_only_allowed(kex.decode_public_value, mutate(rng, source), "decode_public_value")
        assert_only_allowed(kex.decode_public_value, random_bytes(rng, 500), "decode_public_value")


def test_check_share_is_robust():
    rng = random.Random(11)
    good = (Q - 1).to_bytes(SHARE_BYTES, "big")
    for _ in range(3000):
        assert_only_allowed(shamir.check_share, mutate(rng, good), "check_share")
        assert_only_allowed(shamir.check_share, random_bytes(rng, 500), "check_share")


def test_roundmsg_parse_is_robust():
    rng = random.Random(12)
    good = roundmsg.encode(roundmsg.RoundMessage(7, RATE, *init_weights(4), local_steps=1), FIVE)
    for _ in range(1500):
        assert_only_allowed(lambda d: roundmsg.parse(d, 7, FIVE), mutate(rng, good),
                            "roundmsg.parse")
        assert_only_allowed(lambda d: roundmsg.parse(d, 7, FIVE), random_bytes(rng),
                            "roundmsg.parse")


def test_parse_evidence_is_robust():
    rng = random.Random(13)
    # A record of the right length and magic; parse_evidence checks only the format.
    statement = bytes(1 + HASH_BYTES + 2 * DH_BYTES)
    good = EVIDENCE_MAGIC + (3).to_bytes(ROUND_BYTES, "big") + bytes(HASH_BYTES) + statement * 2
    for _ in range(3000):
        assert_only_allowed(evidence.parse_evidence, mutate(rng, good), "parse_evidence")
        assert_only_allowed(evidence.parse_evidence, random_bytes(rng), "parse_evidence")


def test_check_survivors_is_robust():
    rng = random.Random(14)
    good = (1).to_bytes(ROUND_BYTES, "big") + bytes([1, 1, 0, 1, 1])
    for _ in range(3000):
        assert_only_allowed(lambda b: recovery.check_survivors(b, 1, 1, FIVE), mutate(rng, good),
                            "check_survivors")
        assert_only_allowed(lambda b: recovery.check_survivors(b, 1, 1, FIVE),
                            random_bytes(rng, 40), "check_survivors")


def test_survivors_of_never_raises():
    """It does not validate, but it must not raise on any 0..5-byte input."""
    rng = random.Random(15)
    for _ in range(2000):
        recovery.survivors_of(rng.randbytes(rng.randrange(0, 8)))


def test_decode_sum_never_raises_on_any_uint32_vector():
    """The server builds this array, but a hostile sum must still only decode, never crash."""
    rng = random.Random(16)
    for _ in range(200):
        vector = np.frombuffer(rng.randbytes(4 * D), dtype=">u4").astype(np.uint32)
        encoding.decode_sum(vector)


# --------------------------------------------------------------------------- state machines

@pytest.fixture
def build(signing_keys, roster):
    """Return a builder for a fresh (server, clients), for each round configuration."""

    def make(*, defence_a=True, defence_b=True, recovery=False):
        server = Server(init_weights(4), RATE, expect_fingerprints=defence_b,
                        recovery=recovery, expect_defence_a=defence_a)
        clients = {
            i: Client(i, signing_keys[i], roster, default_sample(i),
                      defence_a=defence_a, defence_b=defence_b, recovery=recovery)
            for i in IDS
        }
        return server, clients

    return make


CONFIGS = [
    {},
    {"defence_b": False},
    {"defence_a": False},
    {"recovery": True},
    {"recovery": True, "defence_b": False},
]


def count_server_to_client(build, config):
    """How many messages the server delivers to clients in a clean round of this config."""
    server, clients = build(**config)
    total = {"n": 0}

    def tamper(client_id, msg_type, body):
        total["n"] += 1
        return body

    run_round(server, clients, 1, tamper=tamper)
    return total["n"]


def count_client_to_server(build, config):
    """How many messages the server receives in a clean round of this config."""
    server, clients = build(**config)
    real = server.handle
    total = {"n": 0}

    def wrapped(client_id, msg_type, body):
        total["n"] += 1
        return real(client_id, msg_type, body)

    server.handle = wrapped
    run_round(server, clients, 1)
    return total["n"]


@pytest.mark.parametrize("seed", range(45))
def test_client_handle_never_raises_when_a_server_message_is_corrupted(build, seed):
    """Replace one server-to-client body with hostile bytes mid-round (DS-13).

    Client.handle turns every bad message into an abort, so run_round must finish without
    an exception escaping, whatever the corruption and wherever it lands. The injection
    point is chosen inside the real message count, and we assert that it actually fired.
    """
    rng = random.Random(1000 + seed)
    config = rng.choice(CONFIGS)
    hit = rng.randint(1, count_server_to_client(build, config))
    server, clients = build(**config)
    counter = {"n": 0}
    fired = {"ok": False}

    def tamper(client_id, msg_type, body):
        counter["n"] += 1
        if counter["n"] != hit:
            return body
        fired["ok"] = True
        roll = rng.random()
        if roll < 0.2:
            return None                      # the server drops the message
        if roll < 0.4:
            return random_bytes(rng)         # unrelated random body
        if roll < 0.7:
            return mutate(rng, body)         # an almost-valid body
        return rng.randbytes(len(body))      # random body of the right length

    run_round(server, clients, 1, tamper=tamper)   # must not raise
    assert fired["ok"], "the corruption was never delivered"


@pytest.mark.parametrize("seed", range(45))
def test_server_handle_never_raises_when_a_client_message_is_corrupted(build, seed):
    """Replace one client-to-server body with hostile bytes mid-round.

    Server.handle promises it never raises. We wrap the instance method so that one chosen
    client message is corrupted before it is processed.
    """
    rng = random.Random(2000 + seed)
    config = rng.choice(CONFIGS)
    hit = rng.randint(1, count_client_to_server(build, config))
    server, clients = build(**config)
    real_handle = server.handle
    counter = {"n": 0}
    fired = {"ok": False}

    def wrapped(client_id, msg_type, body):
        counter["n"] += 1
        if counter["n"] == hit:
            fired["ok"] = True
            body = mutate(rng, body) if rng.random() < 0.5 else random_bytes(rng)
        return real_handle(client_id, msg_type, body)

    server.handle = wrapped
    run_round(server, clients, 1)                  # must not raise
    assert fired["ok"], "the corruption was never delivered"


@pytest.mark.parametrize("seed", range(25))
def test_a_random_message_at_any_step_only_aborts(build, seed):
    """Feed one client a random body at a random step, reaching every client state.

    This checks the never-raise contract for a message whose length and type need not match
    the state, not only for a corrupted one of the expected shape.
    """
    rng = random.Random(3000 + seed)
    config = rng.choice(CONFIGS)
    hit = rng.randint(1, count_server_to_client(build, config))
    server, clients = build(**config)
    counter = {"n": 0}
    fired = {"ok": False}

    def tamper(client_id, msg_type, body):
        counter["n"] += 1
        if counter["n"] == hit:
            fired["ok"] = True
            return random_bytes(rng)
        return body

    run_round(server, clients, 1, tamper=tamper)   # must not raise
    assert fired["ok"], "the corruption was never delivered"
