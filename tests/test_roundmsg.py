"""Tests of the round message and its fingerprint (design specification, section 5)."""

import dataclasses
import hashlib
import struct

import numpy as np
import pytest

from secagg.errors import ProtocolError
from secagg.params import WEIGHT_LIMIT
from secagg.roundmsg import RoundMessage, encode, fingerprint, parse
from secagg.cohort import Cohort

FIVE = Cohort(5)  # the default number of clients

ROUND = 0x0102030405060708
RATE = 0.125
TOTAL = 203_656

# byte offset where each field starts, taken from the table in section 5
MAGIC_AT = 0
ROUND_AT = 12
COUNT_AT = 20
IDS_AT = 21
INPUTS_AT = 26
HIDDEN_AT = 30
OUTPUTS_AT = 34
ACTIVATION_AT = 38
LOSS_AT = 39
RATE_AT = 40
STEPS_AT = 48
BATCH_AT = 52
W1_AT = 56
B1_AT = W1_AT + 8 * 32 * 784
W2_AT = B1_AT + 8 * 32
B2_AT = W2_AT + 8 * 10 * 32

REGIONS = [MAGIC_AT, ROUND_AT, COUNT_AT, IDS_AT, INPUTS_AT, HIDDEN_AT, OUTPUTS_AT,
           ACTIVATION_AT, LOSS_AT, RATE_AT, STEPS_AT, BATCH_AT, W1_AT, B1_AT, W2_AT,
           B2_AT, TOTAL]


def make_message(round_no=ROUND, learning_rate=RATE, local_steps=1):
    """A valid message with random weights from a fixed seed."""
    rng = np.random.default_rng(5)
    return RoundMessage(
        round_no=round_no,
        learning_rate=learning_rate,
        W1=rng.standard_normal((32, 784)),
        b1=rng.standard_normal(32),
        W2=rng.standard_normal((10, 32)),
        b2=rng.standard_normal(10),
        local_steps=local_steps,
    )


def bytes_by_hand(msg):
    """The message of section 5, built field by field without the module."""
    out = b"SECAGG-RM-v1"
    out += struct.pack(">Q", msg.round_no)
    out += struct.pack(">B5B", 5, 1, 2, 3, 4, 5)
    out += struct.pack(">III", 784, 32, 10)
    out += struct.pack(">BB", 1, 1)
    out += struct.pack(">d", msg.learning_rate)
    out += struct.pack(">II", msg.local_steps, 1)
    for array in (msg.W1, msg.b1, msg.W2, msg.b2):
        out += array.astype(">f8").tobytes(order="C")
    return out


def patched(offset, new_bytes):
    """A valid message with some bytes overwritten at one place."""
    data = bytearray(encode(make_message(), FIVE))
    data[offset:offset + len(new_bytes)] = new_bytes
    return bytes(data)


def assert_rejected(data):
    """The message is refused when the expected round is the honest one."""
    with pytest.raises(ProtocolError):
        parse(data, ROUND, FIVE)


def test_encode_matches_the_layout_built_by_hand_byte_for_byte():
    """Section 5 and DS-12: fixed layout, big-endian, row order."""
    msg = make_message()
    assert encode(msg, FIVE) == bytes_by_hand(msg)


def test_encoded_message_has_the_fixed_total_length():
    """Section 5: 56 header bytes and 25,450 values of 8 bytes."""
    assert len(encode(make_message(), FIVE)) == TOTAL == 56 + 8 * 25_450


def test_header_fields_sit_at_their_documented_offsets():
    """Section 5: magic at 0, round at 12, learning rate at 40, weights from 56."""
    msg = make_message()
    data = encode(msg, FIVE)
    assert data[0:12] == b"SECAGG-RM-v1"
    assert data[12:20] == bytes([1, 2, 3, 4, 5, 6, 7, 8])
    assert data[20:26] == bytes([5, 1, 2, 3, 4, 5])
    assert data[40:48] == struct.pack(">d", RATE)
    assert data[56:64] == struct.pack(">d", msg.W1[0, 0])
    assert data[64:72] == struct.pack(">d", msg.W1[0, 1])
    assert data[B1_AT:B1_AT + 8] == struct.pack(">d", msg.b1[0])
    assert data[W2_AT:W2_AT + 8] == struct.pack(">d", msg.W2[0, 0])
    assert data[B2_AT:B2_AT + 8] == struct.pack(">d", msg.b2[0])
    assert data[-8:] == struct.pack(">d", msg.b2[9])


def test_parse_reads_a_message_built_by_hand():
    """Section 5: the parser follows the table, not only its own encoder."""
    msg = make_message()
    got = parse(bytes_by_hand(msg), ROUND, FIVE)
    assert got.round_no == ROUND
    assert got.learning_rate == RATE
    for name in ("W1", "b1", "W2", "b2"):
        assert np.array_equal(getattr(got, name), getattr(msg, name))


def test_parsed_arrays_are_native_writable_float64_copies():
    """Section 5: the parsed values are independent of the received bytes."""
    got = parse(encode(make_message(), FIVE), ROUND, FIVE)
    for array, shape in ((got.W1, (32, 784)), (got.b1, (32,)), (got.W2, (10, 32)), (got.b2, (10,))):
        assert array.shape == shape
        assert array.dtype == np.float64
        assert array.dtype.isnative
        assert array.flags.writeable


@pytest.mark.parametrize("round_no", [0, 1, 2**64 - 1])
def test_the_smallest_and_largest_round_numbers_survive_a_round_trip(round_no):
    """DS-12: the round number is an unsigned 8-byte integer."""
    data = encode(make_message(round_no=round_no), FIVE)
    assert data[12:20] == round_no.to_bytes(8, "big")
    assert parse(data, round_no, FIVE).round_no == round_no


@pytest.mark.parametrize("round_no", [-1, 2**64])
def test_encode_rejects_a_round_number_out_of_range(round_no):
    """DS-12: the round number must fit 8 bytes."""
    with pytest.raises(ValueError):
        encode(make_message(round_no=round_no), FIVE)


@pytest.mark.parametrize("name, bad", [
    ("W1", np.zeros((784, 32))),
    ("W1", np.zeros(32 * 784)),
    ("b1", np.zeros(31)),
    ("W2", np.zeros((32, 10))),
    ("b2", np.zeros(11)),
    ("W1", np.zeros((32, 784), dtype=np.float32)),
    ("b2", np.zeros(10, dtype=np.int64)),
])
def test_encode_rejects_a_wrong_shape_or_dtype(name, bad):
    """Section 5: the four arrays have fixed shapes and are float64."""
    msg = make_message()
    names = ("round_no", "learning_rate", "W1", "b1", "W2", "b2", "local_steps")
    fields = {key: getattr(msg, key) for key in names}
    fields[name] = bad
    with pytest.raises(ValueError):
        encode(RoundMessage(**fields), FIVE)


@pytest.mark.parametrize("change", [
    lambda data: data[:-1],
    lambda data: data + b"\x00",
    lambda data: b"",
    lambda data: data[:56],
])
def test_a_message_of_the_wrong_length_is_rejected(change):
    """Section 5: no missing and no trailing bytes."""
    assert_rejected(change(encode(make_message(), FIVE)))


@pytest.mark.parametrize("offset", [MAGIC_AT, 11])
def test_a_wrong_magic_is_rejected(offset):
    """Section 5: the magic must be SECAGG-RM-v1."""
    assert_rejected(patched(MAGIC_AT + offset, b"X"))


@pytest.mark.parametrize("other", [ROUND - 1, ROUND + 1, 0])
def test_a_message_for_another_round_is_rejected(other):
    """Section 5: the round must equal the round of ROUND_START."""
    assert_rejected(patched(ROUND_AT, struct.pack(">Q", other)))


def test_a_valid_message_is_rejected_when_another_round_is_expected():
    """Section 5: the caller's round number decides."""
    with pytest.raises(ProtocolError):
        parse(encode(make_message(), FIVE), ROUND + 1, FIVE)


@pytest.mark.parametrize("count", [0, 4, 6, 255])
def test_a_changed_participant_count_is_rejected(count):
    """Section 5 and DS-5: the client count must be exactly 5."""
    assert_rejected(patched(COUNT_AT, bytes([count])))


@pytest.mark.parametrize("ids", [
    (1, 2, 3, 4, 6),
    (1, 2, 3, 4, 4),
    (1, 1, 1, 1, 1),
    (2, 1, 3, 4, 5),
    (0, 1, 2, 3, 4),
])
def test_a_changed_id_list_is_rejected(ids):
    """Section 5 and DS-5: the ids must be 1,2,3,4,5 in this order."""
    assert_rejected(patched(IDS_AT, bytes(ids)))


@pytest.mark.parametrize("offset, value", [
    (INPUTS_AT, 783),
    (INPUTS_AT, 0),
    (HIDDEN_AT, 31),
    (HIDDEN_AT, 33),
    (OUTPUTS_AT, 9),
    (OUTPUTS_AT, 11),
])
def test_wrong_structure_numbers_are_rejected(offset, value):
    """Section 5: the structure must be 784, 32, 10."""
    assert_rejected(patched(offset, struct.pack(">I", value)))


@pytest.mark.parametrize("offset", [ACTIVATION_AT, LOSS_AT])
@pytest.mark.parametrize("code", [0, 2, 255])
def test_a_wrong_activation_or_loss_code_is_rejected(offset, code):
    """Section 5: activation and loss must both be 1."""
    assert_rejected(patched(offset, bytes([code])))


@pytest.mark.parametrize("rate", [
    np.nan, np.inf, -np.inf, -0.1, -5e-324, float(np.nextafter(1.0, 2.0)), 2.0,
])
def test_a_learning_rate_that_is_not_finite_or_out_of_range_is_rejected(rate):
    """Section 5: the learning rate is finite and 0 <= lr <= 1."""
    assert_rejected(patched(RATE_AT, struct.pack(">d", rate)))


@pytest.mark.parametrize("rate", [0.0, 1.0])
def test_a_learning_rate_at_either_end_of_the_range_is_accepted(rate):
    """Sections 5 and 10: zero is accepted on purpose, and so is one."""
    assert parse(patched(RATE_AT, struct.pack(">d", rate)), ROUND, FIVE).learning_rate == rate


@pytest.mark.parametrize("value", [0, 2, 2**32 - 1])
def test_a_wrong_batch_size_is_rejected(value):
    """Section 5: a batch of one."""
    assert_rejected(patched(BATCH_AT, struct.pack(">I", value)))


@pytest.mark.parametrize("value", [0, 11, 2**32 - 1])
def test_a_number_of_local_steps_outside_the_limits_is_rejected(value):
    """DS-1 and section 5: the server chooses the number, but only from 1 to 10."""
    assert_rejected(patched(STEPS_AT, struct.pack(">I", value)))


@pytest.mark.parametrize("value", [1, 2, 10])
def test_a_number_of_local_steps_inside_the_limits_is_returned(value):
    """Section 5: 1 to 10. Both ends are accepted."""
    assert parse(patched(STEPS_AT, struct.pack(">I", value)), ROUND, FIVE).local_steps == value


@pytest.mark.parametrize("value", [0, 1, 11, 2**32 - 1])
def test_encode_writes_any_unsigned_number_of_local_steps(value):
    """Interfaces, local steps: a malicious server may send anything."""
    msg = make_message(local_steps=value)
    assert encode(msg, FIVE) == bytes_by_hand(msg)


@pytest.mark.parametrize("value", [-1, 2**32, 2.0, None])
def test_encode_refuses_a_number_of_local_steps_that_does_not_fit(value):
    """Interfaces, local steps: a ValueError, not an error of the struct module."""
    with pytest.raises(ValueError):
        encode(make_message(local_steps=value), FIVE)


def test_a_message_without_the_number_of_local_steps_cannot_be_built():
    """Interfaces, local steps: the field has no default, so it cannot be forgotten."""
    fields = {f.name: getattr(make_message(), f.name) for f in dataclasses.fields(RoundMessage)}
    del fields["local_steps"]
    with pytest.raises(TypeError):
        RoundMessage(**fields)


def test_a_message_with_one_local_step_has_the_recorded_fingerprint():
    """Section 9: these bytes were recorded before a client could do several steps."""
    arrays, start = [], 0
    for shape in [(32, 784), (32,), (10, 32), (10,)]:
        size = int(np.prod(shape))
        values = (np.arange(start, start + size) % 1000 - 500) / 256.0  # exact in float64
        arrays.append(values.reshape(shape))
        start += size
    message = encode(RoundMessage(7, 0.1, *arrays, local_steps=1), FIVE)
    assert fingerprint(message).hex() == (
        "b8d4850e882e2801aecf6e684387cd9afc478578a078b7c9919a7c9bf4109097"
    )


@pytest.mark.parametrize("bad", [np.nan, np.inf, -np.inf])
@pytest.mark.parametrize("offset", [
    W1_AT, W1_AT + 8 * 1000, B1_AT - 8,
    B1_AT, W2_AT - 8,
    W2_AT, B2_AT - 8,
    B2_AT, TOTAL - 8,
])
def test_a_non_finite_weight_in_any_array_is_rejected(offset, bad):
    """Section 5: every value of W1, b1, W2 and b2 must be finite."""
    assert_rejected(patched(offset, struct.pack(">d", bad)))


def test_the_weight_limit_is_one_million():
    """DS-15 and design section 5: the largest absolute value of a weight."""
    assert WEIGHT_LIMIT == 1.0e6


# the first and the last value of each of the four arrays
WEIGHT_PLACES = {
    "W1_first": W1_AT, "W1_last": B1_AT - 8,
    "b1_first": B1_AT, "b1_last": W2_AT - 8,
    "W2_first": W2_AT, "W2_last": B2_AT - 8,
    "b2_first": B2_AT, "b2_last": TOTAL - 8,
}
JUST_ABOVE = float(np.nextafter(1.0e6, np.inf))


@pytest.mark.parametrize("value", [JUST_ABOVE, -JUST_ABOVE], ids=["positive", "negative"])
@pytest.mark.parametrize("offset", list(WEIGHT_PLACES.values()), ids=list(WEIGHT_PLACES))
def test_a_weight_just_above_the_limit_is_rejected(offset, value):
    """DS-15: no weight may be larger than 10^6 in absolute value."""
    assert_rejected(patched(offset, struct.pack(">d", value)))


@pytest.mark.parametrize("value", [1.0e6, -1.0e6], ids=["positive", "negative"])
@pytest.mark.parametrize("offset", list(WEIGHT_PLACES.values()), ids=list(WEIGHT_PLACES))
def test_a_weight_exactly_at_the_limit_is_accepted(offset, value):
    """DS-15: the limit itself is allowed."""
    got = parse(patched(offset, struct.pack(">d", value)), ROUND, FIVE)
    values = np.concatenate([got.W1.ravel(), got.b1, got.W2.ravel(), got.b2])
    assert values[(offset - W1_AT) // 8] == value


def test_fingerprint_is_sha256_of_the_exact_bytes():
    """DS-6: h = SHA-256(the bytes received)."""
    data = encode(make_message(), FIVE)
    assert fingerprint(data) == hashlib.sha256(data).digest()
    assert len(fingerprint(data)) == 32


def test_fingerprint_does_not_parse_or_re_encode_its_input():
    """DS-6: any byte string is hashed as it is."""
    data = b"not a round message"
    assert fingerprint(data) == hashlib.sha256(data).digest()


@pytest.mark.parametrize("start, end", list(zip(REGIONS[:-1], REGIONS[1:])))
def test_changing_one_byte_in_any_field_changes_the_fingerprint(start, end):
    """Section 13 and DS-7: changing any single field changes h."""
    data = encode(make_message(), FIVE)
    for position in (start, end - 1):
        changed = bytearray(data)
        changed[position] ^= 1
        assert fingerprint(bytes(changed)) != fingerprint(data)


def test_a_different_learning_rate_gives_a_different_fingerprint():
    """DS-7: the training settings are covered by h, not only the weights."""
    rigged = encode(make_message(learning_rate=0.0), FIVE)
    assert fingerprint(rigged) != fingerprint(encode(make_message(), FIVE))


def test_a_round_message_is_frozen_and_can_be_compared():
    """DS-6: a received message is not changed; comparing two messages must not raise."""
    first = make_message()
    second = make_message()
    with pytest.raises(dataclasses.FrozenInstanceError):
        first.learning_rate = 0.0
    assert first == first
    assert isinstance(first == second, bool)
