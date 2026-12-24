"""Checks the authenticated key agreement (design specification, section 6, step 1).

The adverts in the negative tests are built and signed by hand with the library,
so each one is valid in every respect except the one that its test names.
"""
import hashlib

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dh, padding

from secagg import kex
from secagg.errors import ProtocolError
from secagg.group15 import G, P
from secagg.kex import (
    advert_signed_bytes,
    check_key_list,
    dh_public_bytes,
    key_list_hash,
    make_advert,
    new_dh_key,
    shared_secret,
)
from secagg.cohort import Cohort

FIVE = Cohort(5)  # the default number of clients

ROUND = 0x0102030405060708  # eight different bytes, so a wrong byte order shows
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)


def signed_part(round_no, client_id, pub, label=b"secagg/kex/v1"):
    """label, r (8 bytes), id (1 byte), pub (384 bytes)."""
    return label + round_no.to_bytes(8, "big") + bytes([client_id]) + pub


def build_advert(round_no, client_id, pub, signing_key):
    """A KEY_ADVERT body with a correct signature by `signing_key`."""
    signature = signing_key.sign(signed_part(round_no, client_id, pub), PSS, hashes.SHA256())
    return round_no.to_bytes(8, "big") + bytes([client_id]) + pub + signature


def number(value):
    """A DH value as 384 bytes, big-endian, left-padded with zeros."""
    return value.to_bytes(384, "big")


def small_dh_key(x):
    """A DH key with a tiny private exponent, so its public value 2^x has many leading zeros."""
    group = dh.DHParameterNumbers(P, G)
    public = dh.DHPublicNumbers(pow(G, x, P), group)
    return dh.DHPrivateNumbers(x, public).private_key()


def check(adverts, own_id, own_advert, roster):
    """Runs check_key_list on five entries given as a dict by position."""
    body = b"".join(adverts[position] for position in sorted(adverts))
    return check_key_list(body, ROUND, own_id, own_advert, roster)


@pytest.fixture(scope="module")
def pubs():
    """Five public values. Any power of 2 is a group element; no private key is needed here."""
    return {i: number(pow(G, 10**80 + i, P)) for i in (1, 2, 3, 4, 5)}


@pytest.fixture(scope="module")
def honest(pubs, signing_keys):
    """Five honest adverts, by client id. Tests copy this dict before changing it."""
    return {i: build_advert(ROUND, i, pubs[i], signing_keys[i]) for i in (1, 2, 3, 4, 5)}


# --- DH keys


def test_a_new_dh_key_is_in_group_15():
    """Section 2: the prime of RFC 3526 group 15 and generator 2."""
    numbers = new_dh_key().private_numbers().public_numbers
    assert numbers.parameter_numbers.p == P
    assert numbers.parameter_numbers.g == 2


def test_two_new_dh_keys_have_different_public_values():
    """DS-9: DH keys are new in every round."""
    assert dh_public_bytes(new_dh_key()) != dh_public_bytes(new_dh_key())


def test_dh_public_bytes_is_g_to_the_x_in_384_bytes():
    """DS-12: 384 bytes, big-endian."""
    key = new_dh_key()
    x = key.private_numbers().x
    assert dh_public_bytes(key) == number(pow(2, x, P))


def test_a_small_public_value_is_left_padded_with_zeros():
    """DS-12: left-padded to 384 bytes. The public value is 2^10 = 1024."""
    assert dh_public_bytes(small_dh_key(10)) == bytes(382) + b"\x04\x00"


# --- shared secret


def test_both_sides_compute_the_same_secret():
    """Section 7, step 1: the secret is symmetric."""
    a, b = new_dh_key(), new_dh_key()
    assert shared_secret(a, dh_public_bytes(b)) == shared_secret(b, dh_public_bytes(a))


def test_the_shared_secret_is_the_peer_value_to_the_x_in_384_bytes():
    """Section 7, step 1: s = pub^x mod p, 384 bytes."""
    key = new_dh_key()
    peer = pow(2, 10**80, P)
    secret = shared_secret(key, number(peer))
    assert len(secret) == 384
    assert secret == number(pow(peer, key.private_numbers().x, P))


def test_a_small_shared_secret_is_left_padded_with_zeros():
    """Section 2, library facts: always 384 bytes. The secret is 2^10 = 1024."""
    assert shared_secret(small_dh_key(10), number(2)) == bytes(382) + b"\x04\x00"


# --- making an advert


def test_the_signed_bytes_are_label_round_id_and_public_value(pubs):
    """Section 6, step 1, and DS-12: exact byte layout."""
    expected = b"secagg/kex/v1" + bytes([1, 2, 3, 4, 5, 6, 7, 8]) + b"\x03" + pubs[3]
    assert advert_signed_bytes(ROUND, 3, pubs[3]) == expected


def test_an_advert_has_the_specified_fields(signing_keys):
    """Section 4, type 2: r, id, public value, signature."""
    key = new_dh_key()
    advert = make_advert(ROUND, 3, key, signing_keys[3])
    assert len(advert) == 777
    assert advert[0:8] == ROUND.to_bytes(8, "big")
    assert advert[8] == 3
    assert advert[9:393] == number(key.private_numbers().public_numbers.y)


def test_the_advert_signature_verifies_by_hand(signing_keys, public_keys):
    """Section 6, step 1: the signature covers label, r, id and public value."""
    advert = make_advert(ROUND, 3, new_dh_key(), signing_keys[3])
    pub, signature = advert[9:393], advert[393:]
    # raises if invalid
    public_keys[3].verify(signature, signed_part(ROUND, 3, pub), PSS, hashes.SHA256())


# --- checking an honest key list


@pytest.mark.parametrize("own_id", [1, 2, 3, 4, 5])
def test_every_client_accepts_an_honest_key_list(honest, pubs, roster, own_id):
    """Section 6, step 1. This also shows that the hand-built adverts are valid."""
    assert check(honest, own_id, honest[own_id], roster) == pubs


def test_adverts_made_by_make_advert_are_accepted(signing_keys, roster):
    """Section 6, step 1: normal operation from key generation to the checked list."""
    keys = {i: new_dh_key() for i in (1, 2, 3, 4, 5)}
    adverts = {i: make_advert(ROUND, i, keys[i], signing_keys[i]) for i in keys}
    assert check(adverts, 2, adverts[2], roster) == {i: dh_public_bytes(keys[i]) for i in keys}


@pytest.mark.parametrize("value", [2, P - 2], ids=["2", "p-2"])
def test_the_limits_of_the_range_are_accepted(honest, signing_keys, roster, value):
    """Section 6, step 1: 2 <= pub <= p-2, both ends included."""
    adverts = dict(honest)
    adverts[3] = build_advert(ROUND, 3, number(value), signing_keys[3])
    assert check(adverts, 1, honest[1], roster)[3] == number(value)


# --- bad public values, correctly signed


@pytest.mark.parametrize(
    "value", [0, 1, P - 1, P, P + 2, 2**3072 - 1], ids=["0", "1", "p-1", "p", "p+2", "all-ones"]
)
def test_a_correctly_signed_value_outside_the_range_is_rejected(
    honest, signing_keys, roster, value
):
    """Section 6, step 1: 2 <= pub <= p-2. The signature is valid, so only the range rejects it."""
    adverts = dict(honest)
    adverts[3] = build_advert(ROUND, 3, number(value), signing_keys[3])
    with pytest.raises(ProtocolError):
        check(adverts, 1, honest[1], roster)


# --- bad signatures


@pytest.mark.parametrize("position", [1, 2, 3, 4])
def test_a_forged_signature_at_any_position_is_rejected(honest, roster, position):
    """Section 13: forged signature. Every position must be checked."""
    adverts = dict(honest)
    adverts[position] = honest[position][:-1] + bytes([honest[position][-1] ^ 1])
    with pytest.raises(ProtocolError):
        check(adverts, 5, honest[5], roster)


def test_a_signature_by_a_key_outside_the_roster_is_rejected(honest, pubs, outsider_key, roster):
    """DS-5: only roster keys are trusted."""
    adverts = dict(honest)
    adverts[3] = build_advert(ROUND, 3, pubs[3], outsider_key)
    with pytest.raises(ProtocolError):
        check(adverts, 1, honest[1], roster)


def test_a_signature_by_another_client_is_rejected(honest, pubs, signing_keys, roster):
    """Section 6, step 1: position j is verified under roster key j, not under any roster key."""
    adverts = dict(honest)
    adverts[3] = build_advert(ROUND, 3, pubs[3], signing_keys[4])
    with pytest.raises(ProtocolError):
        check(adverts, 1, honest[1], roster)


def test_a_public_value_replaced_by_the_server_is_rejected(honest, roster):
    """Section 6, step 1: the man-in-the-middle case. The new value is in range but not signed."""
    adverts = dict(honest)
    adverts[3] = honest[3][:9] + dh_public_bytes(new_dh_key()) + honest[3][393:]
    with pytest.raises(ProtocolError):
        check(adverts, 1, honest[1], roster)


def test_a_signature_made_under_another_label_is_rejected(honest, pubs, signing_keys, roster):
    """DS-12: the label separates adverts from fingerprints."""
    other = signed_part(ROUND, 3, pubs[3], label=b"secagg/fp/v1")
    signature = signing_keys[3].sign(other, PSS, hashes.SHA256())
    adverts = dict(honest)
    adverts[3] = honest[3][:393] + signature
    with pytest.raises(ProtocolError):
        check(adverts, 1, honest[1], roster)


# --- wrong round


def test_an_advert_validly_signed_for_another_round_is_rejected(
    honest, pubs, signing_keys, roster
):
    """Section 13: advert from another round."""
    adverts = dict(honest)
    adverts[3] = build_advert(ROUND - 1, 3, pubs[3], signing_keys[3])
    with pytest.raises(ProtocolError):
        check(adverts, 1, honest[1], roster)


def test_an_old_advert_with_a_rewritten_round_field_is_rejected(
    honest, pubs, signing_keys, roster
):
    """Section 6, step 1: the round field looks right, so only the signature can reject it."""
    old = build_advert(ROUND - 1, 3, pubs[3], signing_keys[3])
    adverts = dict(honest)
    adverts[3] = ROUND.to_bytes(8, "big") + old[8:]
    with pytest.raises(ProtocolError):
        check(adverts, 1, honest[1], roster)


def test_a_wrong_round_field_is_rejected_even_if_the_signature_is_for_this_round(honest, roster):
    """Section 6, step 1: the signature over the rebuilt bytes is valid; the round check rejects."""
    adverts = dict(honest)
    adverts[3] = (ROUND + 1).to_bytes(8, "big") + honest[3][8:]
    with pytest.raises(ProtocolError):
        check(adverts, 1, honest[1], roster)


# --- wrong position


def test_a_wrong_id_field_is_rejected_even_if_the_signature_is_for_this_position(honest, roster):
    """Section 6, step 1: the signature over the rebuilt bytes is valid; the id check rejects."""
    adverts = dict(honest)
    adverts[3] = honest[3][:8] + b"\x04" + honest[3][9:]
    with pytest.raises(ProtocolError):
        check(adverts, 1, honest[1], roster)


def test_a_duplicated_entry_is_rejected(honest, roster):
    """Section 13: position 2 holds a copy of the valid entry of client 1."""
    adverts = dict(honest)
    adverts[2] = honest[1]
    with pytest.raises(ProtocolError):
        check(adverts, 5, honest[5], roster)


def test_entries_in_the_wrong_order_are_rejected(honest, roster):
    """Section 13: all five entries are valid, but 1 and 2 are swapped."""
    adverts = dict(honest)
    adverts[1], adverts[2] = honest[2], honest[1]
    with pytest.raises(ProtocolError):
        check(adverts, 5, honest[5], roster)


# --- own entry


def test_another_valid_advert_in_place_of_the_own_entry_is_rejected(honest, signing_keys, roster):
    """Section 6, step 1: validly signed by the same client for this round, but not what it sent."""
    adverts = dict(honest)
    adverts[2] = build_advert(ROUND, 2, dh_public_bytes(new_dh_key()), signing_keys[2])
    with pytest.raises(ProtocolError):
        check(adverts, 2, honest[2], roster)


def test_the_own_entry_with_a_different_valid_signature_is_rejected(
    honest, pubs, signing_keys, roster
):
    """Section 6, step 1: the own entry must be byte-identical, signature included."""
    adverts = dict(honest)
    adverts[2] = build_advert(ROUND, 2, pubs[2], signing_keys[2])
    assert adverts[2] != honest[2]
    with pytest.raises(ProtocolError):
        check(adverts, 2, honest[2], roster)


# --- wrong length


def test_an_empty_key_list_is_rejected(honest, roster):
    """Section 4, type 3: exactly five adverts."""
    with pytest.raises(ProtocolError):
        check_key_list(b"", ROUND, 1, honest[1], roster)


def test_a_key_list_with_only_four_adverts_is_rejected(honest, roster):
    """Section 4, type 3: exactly five adverts."""
    adverts = dict(honest)
    del adverts[5]
    with pytest.raises(ProtocolError):
        check(adverts, 1, honest[1], roster)


def test_a_key_list_with_the_last_byte_missing_is_rejected(honest, roster):
    """Section 4, type 3: the length is fixed."""
    body = b"".join(honest[i] for i in (1, 2, 3, 4, 5))
    with pytest.raises(ProtocolError):
        check_key_list(body[:-1], ROUND, 1, honest[1], roster)


def test_a_key_list_with_an_extra_byte_is_rejected(honest, roster):
    """Section 4, type 3: five valid adverts and one trailing byte."""
    body = b"".join(honest[i] for i in (1, 2, 3, 4, 5))
    with pytest.raises(ProtocolError):
        check_key_list(body + b"\x00", ROUND, 1, honest[1], roster)


def test_a_key_list_with_a_sixth_advert_is_rejected(honest, roster):
    """Section 4, type 3: five valid adverts followed by a repeated one."""
    body = b"".join(honest[i] for i in (1, 2, 3, 4, 5)) + honest[5]
    with pytest.raises(ProtocolError):
        check_key_list(body, ROUND, 1, honest[1], roster)


# --- the key-list hash T


def test_the_key_list_hash_equals_a_direct_sha256(pubs):
    """Section 6, step 1: T = SHA-256(label, r, 1, pub_1, ..., 5, pub_5)."""
    hasher = hashlib.sha256(b"secagg/keys/v1")
    hasher.update(ROUND.to_bytes(8, "big"))
    for client_id in (1, 2, 3, 4, 5):
        hasher.update(bytes([client_id]))
        hasher.update(pubs[client_id])
    assert key_list_hash(ROUND, pubs, FIVE) == hasher.digest()


def test_the_key_list_hash_does_not_depend_on_dictionary_order(pubs):
    """Section 6, step 1: the order is always 1 to 5."""
    reordered = {i: pubs[i] for i in (5, 3, 1, 4, 2)}
    assert key_list_hash(ROUND, reordered, FIVE) == key_list_hash(ROUND, pubs, FIVE)


def test_the_key_list_hash_changes_with_the_round(pubs):
    """Section 6, step 1: r is part of T."""
    assert key_list_hash(ROUND, pubs, FIVE) != key_list_hash(ROUND + 1, pubs, FIVE)


@pytest.mark.parametrize("client_id", [1, 2, 3, 4, 5])
def test_the_key_list_hash_changes_with_every_public_value(pubs, client_id):
    """Section 6, step 1: every public value is part of T."""
    changed = {**pubs, client_id: number(2)}
    assert key_list_hash(ROUND, changed, FIVE) != key_list_hash(ROUND, pubs, FIVE)


# --- argument limits


@pytest.mark.parametrize("value", [0, 1, P - 1, P], ids=["0", "1", "p-1", "p"])
def test_shared_secret_refuses_a_peer_value_outside_the_range(value):
    """Section 6, step 1: 2 <= pub <= p-2."""
    with pytest.raises(ProtocolError):
        shared_secret(new_dh_key(), number(value))


@pytest.mark.parametrize("length", [383, 385])
def test_shared_secret_refuses_a_peer_value_of_the_wrong_length(length):
    """DS-12: a DH public value is 384 bytes."""
    with pytest.raises((ProtocolError, ValueError)):
        shared_secret(new_dh_key(), (2).to_bytes(length, "big"))


@pytest.mark.parametrize("own_id", [0, 6])
def test_check_key_list_refuses_an_own_id_that_is_no_client(honest, roster, own_id):
    """Section 2: identifiers are 1 to 5."""
    with pytest.raises((ValueError, ProtocolError)):
        check(honest, own_id, honest[1], roster)


@pytest.mark.parametrize("fault", ["missing id", "extra id", "short value"])
def test_key_list_hash_refuses_anything_but_five_full_public_values(pubs, fault):
    """Section 6, step 1: T covers ids 1 to 5, each with a 384-byte value."""
    values = dict(pubs)
    if fault == "missing id":
        del values[5]
    elif fault == "extra id":
        values[6] = number(2)
    else:
        values[3] = values[3][1:]
    with pytest.raises(ValueError):
        key_list_hash(ROUND, values, FIVE)


@pytest.mark.parametrize("round_no, client_id", [(-1, 3), (2**64, 3), (ROUND, 0), (ROUND, 8)])
def test_an_advert_cannot_be_made_for_a_round_or_id_out_of_range(
    pubs, signing_keys, round_no, client_id
):
    """Section 2 and DS-12: ids are 1 to 7 and a round number is 8 unsigned bytes."""
    with pytest.raises(ValueError):
        make_advert(round_no, client_id, new_dh_key(), signing_keys[3])
    with pytest.raises(ValueError):
        advert_signed_bytes(round_no, client_id, pubs[3])


# --- the public value of an advert (interfaces, "params.py and kex.py (additions)")


def test_advert_public_value_is_bytes_9_to_393_of_a_real_advert(signing_keys):
    """Interfaces, kex.advert_public_value: the 384 bytes of the DH public value."""
    key = new_dh_key()
    advert = make_advert(ROUND, 3, key, signing_keys[3])
    value = kex.advert_public_value(advert)
    assert value == advert[9:393]
    assert value == dh_public_bytes(key)


@pytest.mark.parametrize("length", [776, 778])
def test_advert_public_value_refuses_a_body_of_the_wrong_length(length):
    """Interfaces, kex.advert_public_value: ProtocolError unless len(body) == 777."""
    with pytest.raises(ProtocolError):
        kex.advert_public_value(bytes(length))


def test_advert_public_value_does_not_check_the_signature(signing_keys):
    """Interfaces, kex.advert_public_value: no signature check."""
    advert = make_advert(ROUND, 3, new_dh_key(), signing_keys[3])
    damaged = advert[:-1] + bytes([advert[-1] ^ 1])
    assert kex.advert_public_value(damaged) == advert[9:393]
