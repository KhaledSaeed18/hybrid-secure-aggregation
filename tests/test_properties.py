"""Property-based correctness of the cryptographic core, over random inputs.

The fuzz suite (test_fuzz.py) checks that nothing crashes on hostile bytes. This file checks
the opposite: that the mathematics is exactly right on every input, not only on the fixed
examples of the other tests. Each property is driven by a seeded `random.Random` and a
NumPy generator from it, so a failure names the seed and is reproducible. No hypothesis
library is available, so the sampling is written by hand.

The central property is that the masks cancel: for any updates, any Diffie-Hellman keys and
any number n of clients from 3 to 7, the sum of the n masked updates equals the sum of the n
plain ones, exactly, as uint32 vectors. Its mirror is defence A: if one pair used different
fingerprints, the sum differs. The seed of a property also chooses n, so every n is covered.
"""
import os
import random

import numpy as np
import pytest

from secagg.encoding import add_mod, decode_sum, encode_update, to_signed
from secagg.errors import ProtocolError
from secagg.group15 import Q
from secagg.kex import dh_public_bytes, new_dh_key, shared_secret
from secagg.masks import apply_masks, derive_mask_key, mask_vector
from secagg.params import CLIP, D, MODULUS, SCALE, SEED_BYTES
from secagg.recovery import self_mask
from secagg.shamir import combine, split
from secagg.cohort import Cohort



def cohort_for(seed, smallest=3):
    """The number of clients for a seed: every number from `smallest` to 7 in turn."""
    return Cohort(smallest + seed % (8 - smallest))


def rng_update(gen, spread=40.0):
    """A random float64 update of shape (D,), wider than the clip so clipping is exercised."""
    return gen.uniform(-spread, spread, size=D)


# --------------------------------------------------------------- encoding

@pytest.mark.parametrize("seed", range(30))
def test_encode_is_clip_then_round_to_the_grid(seed):
    """to_signed(encode_update(u)) is exactly u clipped to +/-C and rounded to 1/F."""
    gen = np.random.default_rng(seed)
    u = rng_update(gen)
    expected = np.rint(np.clip(u, -CLIP, CLIP) * SCALE).astype(np.int64)
    assert np.array_equal(to_signed(encode_update(u)), expected)


@pytest.mark.parametrize("seed", range(20))
def test_encode_decode_round_trips_within_half_a_step(seed):
    gen = np.random.default_rng(100 + seed)
    u = gen.uniform(-CLIP, CLIP, size=D)        # inside the clip: only rounding error
    back = to_signed(encode_update(u)).astype(np.float64) / SCALE
    assert np.max(np.abs(back - u)) <= 0.5 / SCALE + 1e-12


def test_a_non_finite_value_is_refused():
    gen = np.random.default_rng(7)
    for bad in (np.nan, np.inf, -np.inf):
        u = gen.uniform(-1, 1, size=D)
        u[gen.integers(0, D)] = bad
        with pytest.raises(ProtocolError):
            encode_update(u)


@pytest.mark.parametrize("seed", range(40))
def test_the_sum_of_n_encoded_updates_never_wraps(seed):
    """The bound n*C*F < 2^31 must hold for every input and n: the decoded sum equals the sum
    of the decoded updates, with no wrap-around."""
    gen = np.random.default_rng(200 + seed)
    updates = [encode_update(rng_update(gen)) for _ in cohort_for(seed).ids]
    decoded_sum = decode_sum(add_mod(updates))
    sum_of_decoded = sum(to_signed(q).astype(np.float64) for q in updates) / SCALE
    assert np.array_equal(decoded_sum, sum_of_decoded)


@pytest.mark.parametrize("seed", range(20))
def test_add_mod_is_order_independent(seed):
    gen = np.random.default_rng(300 + seed)
    vectors = [gen.integers(0, MODULUS, size=64, dtype=np.uint64).astype(np.uint32)
               for _ in range(6)]
    shuffled = vectors[:]
    random.Random(seed).shuffle(shuffled)
    assert np.array_equal(add_mod(vectors), add_mod(shuffled))


# --------------------------------------------------------------- mask cancellation

def pairwise_masks(keys, pubs, round_no, fingerprints, cohort):
    """The masked-update of every client, with fingerprints[i] fed into client i's keys."""
    masked = {}
    encoded = {}
    gen = np.random.default_rng(round_no)
    for i in cohort.ids:
        encoded[i] = encode_update(gen.uniform(-30, 30, size=D))
    for i in cohort.ids:
        masks = {}
        for j in cohort.ids:
            if j == i:
                continue
            secret = shared_secret(keys[i], pubs[j])
            masks[j] = mask_vector(derive_mask_key(secret, round_no, i, j, fingerprints[i]))
        masked[i] = apply_masks(encoded[i], i, masks, cohort)
    return encoded, masked


@pytest.mark.parametrize("seed", range(12))
@pytest.mark.parametrize("defence_a", [False, True])
def test_the_masks_cancel_in_the_sum(seed, defence_a):
    """For any updates and any DH keys, the sum of the masked updates equals the sum of the
    plain ones, exactly. With defence A on, all n share one fingerprint."""
    cohort = cohort_for(seed)
    keys = {i: new_dh_key() for i in cohort.ids}
    pubs = {i: dh_public_bytes(keys[i]) for i in cohort.ids}
    one_fp = os.urandom(32) if defence_a else None
    fingerprints = dict.fromkeys(cohort.ids, one_fp)
    encoded, masked = pairwise_masks(keys, pubs, 1000 + seed, fingerprints, cohort)
    assert np.array_equal(add_mod(list(masked.values())), add_mod(list(encoded.values())))


@pytest.mark.parametrize("seed", range(12))
def test_defence_a_breaks_cancellation_when_one_client_saw_another_message(seed):
    """If one client binds its masks to a different fingerprint, the pairs with it do not
    cancel, so the sum is not the true sum (the chance of a chance match over D values is
    negligible)."""
    cohort = cohort_for(seed)
    keys = {i: new_dh_key() for i in cohort.ids}
    pubs = {i: dh_public_bytes(keys[i]) for i in cohort.ids}
    fingerprints = dict.fromkeys(cohort.ids, os.urandom(32))
    victim = random.Random(seed).choice(cohort.ids)
    fingerprints[victim] = os.urandom(32)       # this client received a different message
    encoded, masked = pairwise_masks(keys, pubs, 2000 + seed, fingerprints, cohort)
    assert not np.array_equal(add_mod(list(masked.values())), add_mod(list(encoded.values())))


@pytest.mark.parametrize("seed", range(10))
def test_a_mask_vector_is_deterministic_and_key_dependent(seed):
    gen = np.random.default_rng(400 + seed)
    k1 = bytes(gen.integers(0, 256, size=32, dtype=np.uint8))
    k2 = bytes(gen.integers(0, 256, size=32, dtype=np.uint8))
    assert np.array_equal(mask_vector(k1), mask_vector(k1))     # same key, same stream
    assert not np.array_equal(mask_vector(k1), mask_vector(k2))  # different keys differ


# --------------------------------------------------------------- the self mask (recovery)

@pytest.mark.parametrize("seed", range(10))
def test_the_self_mask_is_deterministic_and_separates_round_and_client(seed):
    gen = random.Random(500 + seed)
    b = bytes(gen.randbytes(SEED_BYTES))
    assert np.array_equal(self_mask(b, 1, 1), self_mask(b, 1, 1))
    assert not np.array_equal(self_mask(b, 1, 1), self_mask(b, 2, 1))   # the round is in it
    assert not np.array_equal(self_mask(b, 1, 1), self_mask(b, 1, 2))   # the client is in it
    other = bytes(gen.randbytes(SEED_BYTES))
    assert not np.array_equal(self_mask(b, 1, 1), self_mask(other, 1, 1))


@pytest.mark.parametrize("seed", range(10))
def test_adding_then_removing_a_self_mask_is_the_identity(seed):
    gen = np.random.default_rng(600 + seed)
    q = encode_update(rng_update(gen))
    b = os.urandom(SEED_BYTES)
    masked = (q + self_mask(b, 1, 2)).astype(np.uint32)
    recovered = (masked - self_mask(b, 1, 2)).astype(np.uint32)
    assert np.array_equal(recovered, q)


# --------------------------------------------------------------- secret sharing

@pytest.mark.parametrize("seed", range(30))
def test_any_t_shares_rebuild_the_secret(seed):
    cohort = cohort_for(seed)
    gen = random.Random(700 + seed)
    secret = gen.randrange(0, Q)
    shares = split(secret, cohort)
    for _ in range(4):
        some = dict(gen.sample(list(shares.items()), cohort.threshold))
        assert combine(some, cohort) == secret
    assert combine(shares, cohort) == secret         # all n also agree


@pytest.mark.parametrize("seed", range(20))
def test_a_further_share_off_the_polynomial_is_rejected(seed):
    cohort = cohort_for(seed, smallest=4)  # with three clients there is no further share
    gen = random.Random(800 + seed)
    shares = dict(split(gen.randrange(0, Q), cohort))
    victim = gen.choice(cohort.ids)
    bad = (int.from_bytes(shares[victim], "big") + 1 + gen.randrange(Q - 1)) % Q
    shares[victim] = bad.to_bytes(len(shares[victim]), "big")
    with pytest.raises(ProtocolError):
        combine(shares, cohort)                      # n shares, one off the line


@pytest.mark.parametrize("n", range(3, 8))
@pytest.mark.parametrize("secret", [0, 1, 2, Q - 1])
def test_the_edge_secrets_rebuild(secret, n):
    cohort = Cohort(n)
    shares = split(secret, cohort)
    last = cohort.ids[-cohort.threshold:]
    assert combine({i: shares[i] for i in last}, cohort) == secret
