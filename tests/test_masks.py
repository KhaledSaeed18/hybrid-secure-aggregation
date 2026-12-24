"""Checks mask derivation and masking (design specification, section 7)."""
import secrets
import warnings

import numpy as np
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from secagg.masks import apply_masks, derive_mask_key, mask_vector
from secagg.cohort import Cohort

FIVE = Cohort(5)  # the default number of clients

D = 25_450
IDS = (1, 2, 3, 4, 5)
ROUND = 0x0102030405060708  # eight different bytes, so a wrong byte order shows
ROUND_BYTES = bytes([1, 2, 3, 4, 5, 6, 7, 8])


def hkdf(secret, info):
    """HKDF-SHA-256 without salt, 32 bytes, with the library directly."""
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(secret)


@pytest.fixture(scope="module")
def secret():
    """Stands for one DH shared secret."""
    return secrets.token_bytes(384)


@pytest.fixture(scope="module")
def fingerprint():
    return secrets.token_bytes(32)


# --- mask keys


def test_the_mask_key_with_a_fingerprint_equals_a_direct_hkdf(secret, fingerprint):
    """Section 7, step 2: info = label, r, lo, hi, flag 1, fingerprint."""
    info = b"secagg/mask/v1" + ROUND_BYTES + b"\x02" + b"\x04" + b"\x01" + fingerprint
    assert derive_mask_key(secret, ROUND, 2, 4, fingerprint) == hkdf(secret, info)


def test_the_mask_key_without_a_fingerprint_equals_a_direct_hkdf(secret):
    """Section 7, step 2: info = label, r, lo, hi, flag 0, and nothing after it."""
    info = b"secagg/mask/v1" + ROUND_BYTES + b"\x02" + b"\x04" + b"\x00"
    assert derive_mask_key(secret, ROUND, 2, 4, None) == hkdf(secret, info)


def test_both_clients_of_a_pair_derive_the_same_key(secret, fingerprint):
    """Section 7: lo and hi make the derivation symmetric."""
    one_side = derive_mask_key(secret, ROUND, 2, 4, fingerprint)
    other_side = derive_mask_key(secret, ROUND, 4, 2, fingerprint)
    assert one_side == other_side


def test_another_round_gives_another_key(secret, fingerprint):
    """DS-9: the round number is in info."""
    first = derive_mask_key(secret, ROUND, 2, 4, fingerprint)
    assert derive_mask_key(secret, ROUND + 1, 2, 4, fingerprint) != first


@pytest.mark.parametrize("pair", [(1, 4), (2, 5), (1, 2)])
def test_another_pair_gives_another_key(secret, fingerprint, pair):
    """Section 7, step 2: both ids are in info. The secret is the same on purpose."""
    first = derive_mask_key(secret, ROUND, 2, 4, fingerprint)
    assert derive_mask_key(secret, ROUND, *pair, fingerprint) != first


def test_another_fingerprint_gives_another_key(secret, fingerprint):
    """Section 7, step 2: defence A. One changed bit is enough."""
    other = bytes([fingerprint[0] ^ 1]) + fingerprint[1:]
    first = derive_mask_key(secret, ROUND, 2, 4, fingerprint)
    assert derive_mask_key(secret, ROUND, 2, 4, other) != first


def test_defence_a_on_and_off_give_different_keys(secret, fingerprint):
    """Section 7, step 2: the flag and the fingerprint are in info."""
    with_fingerprint = derive_mask_key(secret, ROUND, 2, 4, fingerprint)
    assert derive_mask_key(secret, ROUND, 2, 4, None) != with_fingerprint


def test_another_secret_gives_another_key(secret, fingerprint):
    """Section 7, step 2: the secret is the HKDF input."""
    first = derive_mask_key(secret, ROUND, 2, 4, fingerprint)
    assert derive_mask_key(secrets.token_bytes(384), ROUND, 2, 4, fingerprint) != first


def test_a_client_has_no_mask_key_with_itself(secret, fingerprint):
    """Section 7: a pair is two different clients."""
    with pytest.raises(ValueError):
        derive_mask_key(secret, ROUND, 3, 3, fingerprint)


@pytest.mark.parametrize("length", [0, 32, 383, 385])
def test_a_secret_of_the_wrong_length_is_rejected(fingerprint, length):
    """Section 7, step 1: the secret is 384 bytes."""
    with pytest.raises(ValueError):
        derive_mask_key(bytes(length), ROUND, 2, 4, fingerprint)


@pytest.mark.parametrize("length", [0, 31, 33])
def test_a_fingerprint_of_the_wrong_length_is_rejected(secret, length):
    """Section 7, step 2: 32 bytes. An empty one must not count as "defence A is off"."""
    with pytest.raises(ValueError):
        derive_mask_key(secret, ROUND, 2, 4, bytes(length))


# --- mask vectors


def test_the_mask_vector_equals_a_direct_aes_ctr_keystream():
    """Section 7, step 3: encrypt zeros, counter block zero, big-endian 32-bit integers."""
    key = secrets.token_bytes(32)
    encryptor = Cipher(algorithms.AES(key), modes.CTR(bytes(16))).encryptor()
    keystream = encryptor.update(bytes(4 * D))
    expected = [int.from_bytes(keystream[4 * n : 4 * n + 4], "big") for n in range(D)]
    assert mask_vector(key).tolist() == expected


def test_the_keystream_is_the_encryption_of_the_counters_0_1_2():
    """Section 7, step 3: CTR mode spelled out with single AES block encryptions."""
    key = secrets.token_bytes(32)
    aes = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    keystream = b"".join(aes.update(counter.to_bytes(16, "big")) for counter in (0, 1, 2))
    expected = [int.from_bytes(keystream[4 * n : 4 * n + 4], "big") for n in range(12)]
    assert mask_vector(key, 12).tolist() == expected


def test_the_mask_vector_has_d_elements_of_type_uint32():
    """Section 7, step 3: D unsigned 32-bit integers."""
    mask = mask_vector(secrets.token_bytes(32))
    assert mask.shape == (25_450,)
    assert mask.dtype == np.uint32


def test_a_shorter_mask_vector_is_the_start_of_the_long_one():
    """Section 7, step 3: the first 4 x length keystream bytes; 5 is not a whole AES block."""
    key = secrets.token_bytes(32)
    short = mask_vector(key, 5)
    assert short.shape == (5,)
    assert short.tolist() == mask_vector(key)[:5].tolist()


# --- applying masks


def small_masks(own_id):
    """One mask of three elements for every other client: 10^j in each element."""
    return {j: np.full(3, 10**j, dtype=np.uint32) for j in IDS if j != own_id}


@pytest.mark.parametrize(
    "own_id, mask_sum",
    [
        (1, 100 + 1_000 + 10_000 + 100_000),
        (3, -10 - 100 + 10_000 + 100_000),
        (5, -10 - 100 - 1_000 - 10_000),
    ],
)
def test_masks_of_higher_ids_are_added_and_of_lower_ids_subtracted(own_id, mask_sum):
    """Section 7, step 4: y = q + masks of j > i - masks of j < i, modulo 2^32."""
    q = np.array([0, 7, 2**32 - 1], dtype=np.uint32)
    expected = [(value + mask_sum) % 2**32 for value in (0, 7, 2**32 - 1)]
    assert apply_masks(q, own_id, small_masks(own_id), FIVE).tolist() == expected


def test_the_masked_vector_has_the_shape_of_the_input_and_type_uint32():
    """Section 7, step 4: the result is a vector modulo 2^32."""
    y = apply_masks(np.zeros(3, dtype=np.uint32), 3, small_masks(3), FIVE)
    assert y.shape == (3,)
    assert y.dtype == np.uint32


def test_values_wrap_modulo_two_to_the_32_without_warnings():
    """Section 2: R = 2^32. The first element overflows and the second one underflows."""
    q = np.array([2**32 - 1, 0], dtype=np.uint32)
    masks = {
        1: np.array([0, 5], dtype=np.uint32),
        2: np.array([0, 0], dtype=np.uint32),
        4: np.array([3, 0], dtype=np.uint32),
        5: np.array([0, 0], dtype=np.uint32),
    }
    with warnings.catch_warnings(), np.errstate(all="raise"):
        warnings.simplefilter("error")
        y = apply_masks(q, 3, masks, FIVE)
    assert y.tolist() == [2, 2**32 - 5]


def test_apply_masks_does_not_modify_its_inputs():
    """Section 8 compares the sum with the vectors q that were used, so q must stay unchanged."""
    q = np.array([1, 2, 3], dtype=np.uint32)
    masks = small_masks(3)
    apply_masks(q, 3, masks, FIVE)
    assert q.tolist() == [1, 2, 3]
    assert sorted(masks) == [1, 2, 4, 5]
    for j, mask in masks.items():
        assert mask.tolist() == [10**j] * 3


@pytest.mark.parametrize("dtype", [np.int32, np.int64, np.uint64, np.float64])
def test_an_input_vector_of_another_type_is_rejected(dtype):
    """DS-14: only uint32 vectors are masked."""
    with pytest.raises(ValueError):
        apply_masks(np.zeros(3, dtype=dtype), 3, small_masks(3), FIVE)


@pytest.mark.parametrize("dtype", [np.int32, np.int64, np.uint64, np.float64])
def test_a_mask_of_another_type_is_rejected(dtype):
    """Section 7, step 3: a mask is a uint32 vector."""
    masks = small_masks(3)
    masks[4] = masks[4].astype(dtype)
    with pytest.raises(ValueError):
        apply_masks(np.zeros(3, dtype=np.uint32), 3, masks, FIVE)


@pytest.mark.parametrize("shape", [(1,), (2,), (4,), (1, 3)])
def test_a_mask_of_another_shape_is_rejected(shape):
    """Section 7, step 3: same length as q. Shape (1,) would otherwise be broadcast silently."""
    masks = small_masks(3)
    masks[4] = np.zeros(shape, dtype=np.uint32)
    with pytest.raises(ValueError):
        apply_masks(np.zeros(3, dtype=np.uint32), 3, masks, FIVE)


def test_a_mask_for_the_own_id_is_rejected():
    """Section 7, step 4: the sums run over the other clients only."""
    masks = small_masks(3)
    masks[3] = np.zeros(3, dtype=np.uint32)
    with pytest.raises(ValueError):
        apply_masks(np.zeros(3, dtype=np.uint32), 3, masks, FIVE)


# --- the sum over all five clients


def masked_and_true_sum(fingerprints):
    """Masks five random vectors, one per client, and returns both sums modulo 2^32.

    `fingerprints` gives the fingerprint each client uses (None = defence A off).
    """
    rng = np.random.default_rng()
    pair_secrets = {(i, j): secrets.token_bytes(384) for i in IDS for j in IDS if i < j}
    masked_sum = np.zeros(D, dtype=np.uint32)
    true_sum = np.zeros(D, dtype=np.uint32)
    for i in IDS:
        q = rng.integers(0, 2**32, size=D, dtype=np.uint32)
        masks = {}
        for j in IDS:
            if j != i:
                secret = pair_secrets[min(i, j), max(i, j)]
                masks[j] = mask_vector(derive_mask_key(secret, ROUND, i, j, fingerprints[i]))
        y = apply_masks(q, i, masks, FIVE)
        assert not np.array_equal(y, q)  # the vector really is masked
        masked_sum += y
        true_sum += q
    return masked_sum, true_sum


def test_masks_cancel_in_the_sum_without_a_fingerprint():
    """Section 7 with defence A off: the masked sum equals the true sum exactly."""
    masked_sum, true_sum = masked_and_true_sum({i: None for i in IDS})
    assert np.array_equal(masked_sum, true_sum)


def test_masks_cancel_in_the_sum_with_the_same_fingerprint(fingerprint):
    """Section 7 with defence A on: the masked sum equals the true sum exactly."""
    masked_sum, true_sum = masked_and_true_sum({i: fingerprint for i in IDS})
    assert np.array_equal(masked_sum, true_sum)


def test_masks_do_not_cancel_if_one_client_has_another_fingerprint(fingerprint):
    """Section 11, defence A: client 3 received a different round message."""
    fingerprints = {i: fingerprint for i in IDS}
    fingerprints[3] = secrets.token_bytes(32)
    masked_sum, true_sum = masked_and_true_sum(fingerprints)
    assert not np.array_equal(masked_sum, true_sum)


def test_masks_do_not_cancel_if_the_defence_switches_are_mixed(fingerprint):
    """Section 13, masks: client 3 has defence A off and the others have it on."""
    fingerprints = {i: fingerprint for i in IDS}
    fingerprints[3] = None
    masked_sum, true_sum = masked_and_true_sum(fingerprints)
    assert not np.array_equal(masked_sum, true_sum)


# --- argument limits


def test_apply_masks_refuses_anything_but_four_masks():
    """Section 7, step 4: exactly four masks, one per other client."""
    q = np.zeros(3, dtype=np.uint32)
    three_masks = small_masks(3)
    del three_masks[5]
    with pytest.raises(ValueError):
        apply_masks(q, 3, three_masks, FIVE)
    with pytest.raises(ValueError):
        apply_masks(q, 3, {}, FIVE)


@pytest.mark.parametrize("length", [16, 31])
def test_mask_vector_refuses_a_key_that_is_not_32_bytes(length):
    """Section 7, step 3: AES-256; a 16-byte key would silently select AES-128."""
    with pytest.raises(ValueError):
        mask_vector(bytes(length))


@pytest.mark.parametrize("round_no, own_id, other_id", [
    (ROUND, 0, 4),
    (ROUND, 2, 8),
    (-1, 2, 4),
    (2**64, 2, 4),
])
def test_derive_mask_key_refuses_a_client_id_or_round_out_of_range(
    secret, fingerprint, round_no, own_id, other_id
):
    """Section 2 and DS-12: ids are 1 to 7 and a round number is 8 unsigned bytes."""
    with pytest.raises(ValueError):
        derive_mask_key(secret, round_no, own_id, other_id, fingerprint)
