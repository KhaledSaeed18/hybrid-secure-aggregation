"""Tests of the fixed-point number encoding (design specification, section 8)."""

import warnings

import numpy as np
import pytest

from secagg import params
from secagg.encoding import add_mod, decode_sum, encode_update, to_signed
from secagg.errors import ProtocolError

ONE = 2**24        # the fixed-point scale F
WORD = 2**32       # the modulus R


def full(value):
    """A whole update vector with the same value everywhere."""
    return np.full(params.D, value, dtype=np.float64)


def words(*values):
    """A short uint32 vector."""
    return np.array(values, dtype=np.uint32)


def test_encode_returns_uint32_of_the_same_length():
    """Section 8: the encoded update has D elements of 32 bits."""
    q = encode_update(full(0.25))
    assert q.dtype == np.uint32
    assert q.shape == (params.D,)


@pytest.mark.parametrize("value, expected", [
    (0.0, 0),
    (1.0, ONE),
    (0.5, ONE // 2),
    (-1.0, WORD - ONE),
    (-5.0, WORD - 5 * ONE),
    (-(2.0**-24), WORD - 1),
    (2.0**-24, 1),
])
def test_values_encode_to_hand_computed_integers(value, expected):
    """DS-14: negative values become two's-complement integers, not zero."""
    q = encode_update(full(value))
    assert np.array_equal(q, np.full(params.D, expected, dtype=np.uint32))


def test_elements_are_encoded_each_at_its_own_position():
    """Section 8: encoding is element by element."""
    u = full(0.0)
    u[0] = -1.0
    u[1] = 2.0
    u[-1] = -5.0
    q = encode_update(u)
    assert int(q[0]) == WORD - ONE
    assert int(q[1]) == 2 * ONE
    assert int(q[-1]) == WORD - 5 * ONE
    assert not q[2:-1].any()


@pytest.mark.parametrize("value, expected", [
    (16.0, 2**28),
    (-16.0, WORD - 2**28),
])
def test_values_exactly_at_the_clip_bound_are_kept(value, expected):
    """Section 8: C = 16 encodes to 2^28 in magnitude."""
    assert np.all(encode_update(full(value)) == expected)


@pytest.mark.parametrize("value, expected", [
    (16.0000001, 2**28),
    (17.0, 2**28),
    (1e300, 2**28),
    (-16.0000001, WORD - 2**28),
    (-17.0, WORD - 2**28),
    (-1e300, WORD - 2**28),
])
def test_values_beyond_the_clip_bound_are_clipped(value, expected):
    """Section 8: every element is clipped to [-C, C] before scaling."""
    assert np.all(encode_update(full(value)) == expected)


@pytest.mark.parametrize("bad", [np.nan, np.inf, -np.inf])
@pytest.mark.parametrize("position", [0, 12345, params.D - 1])
def test_a_non_finite_value_anywhere_is_rejected(bad, position):
    """Section 8: a value that is not finite is refused, also infinity, which clipping hides."""
    u = full(0.5)
    u[position] = bad
    with pytest.raises(ProtocolError):
        encode_update(u)


@pytest.mark.parametrize("half_units, expected", [
    (0.5, 0),
    (1.5, 2),
    (2.5, 2),
    (3.5, 4),
    (-0.5, 0),
    (-1.5, WORD - 2),
    (-2.5, WORD - 2),
])
def test_exact_halves_round_to_the_even_integer(half_units, expected):
    """Section 8: q = round_half_even(clip(u) * F)."""
    q = encode_update(full(half_units / ONE))
    assert np.all(q == expected)


@pytest.mark.parametrize("bad", [
    np.zeros(params.D, dtype=np.float32),
    np.zeros(params.D, dtype=np.int64),
    np.zeros(params.D - 1),
    np.zeros(params.D + 1),
    np.zeros((params.D, 1)),
    np.zeros((1, params.D)),
])
def test_encode_rejects_a_wrong_dtype_or_shape(bad):
    """Section 8: the update is float64 of shape (D,)."""
    with pytest.raises(ValueError):
        encode_update(bad)


def test_to_signed_maps_the_upper_half_to_negative_numbers():
    """Section 8: S >= 2^31 means S - 2^32."""
    s = words(0, 1, 2**31 - 1, 2**31, 2**31 + 1, WORD - 1)
    signed = to_signed(s)
    assert signed.dtype == np.int64
    assert signed.tolist() == [0, 1, 2**31 - 1, -(2**31), -(2**31) + 1, -1]


def test_decode_divides_the_signed_value_by_the_scale():
    """Section 8: decoding a sum."""
    s = words(0, ONE, WORD - ONE, 1, WORD - 1, 2**31)
    decoded = decode_sum(s)
    assert decoded.dtype == np.float64
    assert decoded.tolist() == [0.0, 1.0, -1.0, 2.0**-24, -(2.0**-24), -128.0]


def test_add_mod_adds_element_by_element_modulo_two_to_the_32():
    """Section 7: all sums are modulo 2^32."""
    a = words(1, WORD - 1, 2**31, WORD - 1)
    b = words(2, 1, 2**31, WORD - 1)
    c = words(3, 5, 7, WORD - 1)
    total = add_mod([a, b, c])
    assert total.dtype == np.uint32
    assert total.tolist() == [6, 5, 7, WORD - 3]


def test_add_mod_of_one_vector_is_that_vector():
    """Section 8: a sum of one term."""
    a = words(0, 7, WORD - 1)
    assert np.array_equal(add_mod([a]), a)


def test_add_mod_does_not_change_its_inputs():
    """Section 8: adding must leave the encoded vectors as they were."""
    a = words(1, WORD - 1)
    b = words(2, 3)
    add_mod([a, b])
    assert a.tolist() == [1, WORD - 1]
    assert b.tolist() == [2, 3]


def test_add_mod_wraps_around_without_a_warning():
    """Section 7: wrapping modulo 2^32 is intended, so it must be silent."""
    big = np.full(1000, WORD - 1, dtype=np.uint32)
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        total = add_mod([big] * 5)
    assert np.all(total == WORD - 5)


@pytest.mark.parametrize("bad", [
    [],
    [np.zeros(3, dtype=np.int64)],
    [np.zeros(3, dtype=np.uint32), np.zeros(3, dtype=np.uint64)],
    [np.zeros(3, dtype=np.float64), np.zeros(3, dtype=np.float64)],
    [np.zeros(3, dtype=np.uint32), np.zeros(4, dtype=np.uint32)],
    [np.zeros(3, dtype=np.uint32), np.zeros(1, dtype=np.uint32)],
])
def test_add_mod_rejects_an_empty_list_wrong_dtype_or_unequal_shapes(bad):
    """Section 8: only uint32 vectors of one shape can be added."""
    with pytest.raises(ValueError):
        add_mod(bad)


@pytest.mark.parametrize("value", [16.0, -16.0])
def test_five_clients_at_the_bound_decode_exactly(value):
    """Section 8: five times +C or -C gives exactly +80 or -80."""
    total = add_mod([encode_update(full(value)) for _ in range(5)])
    assert np.array_equal(decode_sum(total), full(5 * value))


@pytest.mark.parametrize("value", [16.0, -16.0])
def test_seven_vectors_at_the_bound_still_decode_exactly(value):
    """Section 8: the bound is 5 * 2^28 < 2^31, and the limit is 7 clients."""
    assert params.DEFAULT_CLIENTS * 2**28 == 1_342_177_280 < 2**31
    assert params.MAX_CLIENTS * 2**28 == 1_879_048_192 < 2**31
    assert 7 * 2**28 < 2**31 <= 8 * 2**28
    total = add_mod([encode_update(full(value)) for _ in range(7)])
    assert np.array_equal(decode_sum(total), full(7 * value))


def test_decoding_an_encoded_update_is_within_half_a_step_of_the_clipped_value():
    """Section 8: the precision of the encoding is 2^-24, so the error is at most 2^-25."""
    u = np.random.default_rng(1).uniform(-20.0, 20.0, params.D)
    decoded = decode_sum(encode_update(u))
    assert np.max(np.abs(decoded - np.clip(u, -16.0, 16.0))) <= 2.0**-25


def test_the_sum_of_encoded_updates_equals_the_integer_sum_of_the_rounded_values():
    """Section 8: the aggregate is exact, checked with Python integers."""
    rng = np.random.default_rng(2)
    updates = [rng.uniform(-20.0, 20.0, params.D) for _ in range(5)]
    total = add_mod([encode_update(u) for u in updates])
    signed = to_signed(total)
    for i in (0, 1, 100, 9999, params.D - 1):
        by_hand = sum(round(max(-16.0, min(16.0, float(u[i]))) * ONE) for u in updates)
        assert int(signed[i]) == by_hand


@pytest.mark.parametrize("function", [to_signed, decode_sum])
@pytest.mark.parametrize("dtype", [np.int64, np.uint64, np.float64])
def test_decoding_refuses_a_sum_that_is_not_uint32(function, dtype):
    """DS-14: a sum is a vector of 32-bit words."""
    with pytest.raises(ValueError):
        function(np.zeros(3, dtype=dtype))
