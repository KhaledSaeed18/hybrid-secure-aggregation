"""Checks the signed fingerprints of defence B (design specification, section 6, step 3).

The entries in the negative tests are built and signed by hand with the library, so each
one is valid in every respect except the one that its test names.
"""
import hashlib

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

from secagg.errors import ProtocolError
from secagg.fingerprints import (
    FINGERPRINT_BYTES,
    check_fingerprint_list,
    fingerprint_signed_bytes,
    make_fingerprint,
)

IDS = (1, 2, 3, 4, 5)
OWN = 3  # has both smaller and larger ids around it
OTHERS = (1, 2, 4, 5)
ROUND = 0x0102030405060708  # eight different bytes, so a wrong byte order shows
H = hashlib.sha256(b"the round message").digest()
T = hashlib.sha256(b"the key list").digest()
OTHER_HASH = hashlib.sha256(b"something else").digest()
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)


def signed_part(round_no, client_id, h, t):
    """label, r (8 bytes), id (1 byte), h (32 bytes), T (32 bytes)."""
    return b"secagg/fp/v1" + round_no.to_bytes(8, "big") + bytes([client_id]) + h + t


def build_entry(signing_key, client_id, round_no=ROUND, h=H, t=T):
    """A FINGERPRINT body with a correct signature by `signing_key` over its own fields."""
    signature = signing_key.sign(signed_part(round_no, client_id, h, t), PSS, hashes.SHA256())
    return round_no.to_bytes(8, "big") + bytes([client_id]) + h + t + signature


def signature_verifies(public_key, signature, message):
    """Checks a signature with a direct library call."""
    try:
        public_key.verify(signature, message, PSS, hashes.SHA256())
    except InvalidSignature:
        return False
    return True


def check(entries, own_entry, roster, own_id=OWN):
    """Runs check_fingerprint_list on entries given as a dict by position."""
    body = b"".join(entries[position] for position in sorted(entries))
    return check_fingerprint_list(body, ROUND, own_id, own_entry, H, T, roster)


@pytest.fixture(scope="module")
def honest(signing_keys):
    """Five honest entries, by client id. Tests copy this dict before changing it."""
    return {i: build_entry(signing_keys[i], i) for i in IDS}


# --- building one entry


def test_the_signed_bytes_are_label_round_id_h_and_t():
    """Section 6 step 3 and DS-12: the exact bytes that a fingerprint signs."""
    assert fingerprint_signed_bytes(ROUND, 4, H, T) == signed_part(ROUND, 4, H, T)


def test_a_fingerprint_has_the_documented_layout_and_length(signing_keys):
    """Section 4: r (8), id (1), h (32), T (32), signature (384), together 457 bytes."""
    entry = make_fingerprint(ROUND, 4, H, T, signing_keys[4])
    assert FINGERPRINT_BYTES == 457
    assert len(entry) == 457
    assert entry[:73] == ROUND.to_bytes(8, "big") + b"\x04" + H + T


def test_the_signature_of_a_fingerprint_verifies_over_the_documented_bytes(
    signing_keys, public_keys
):
    """Section 6 step 3: Sign_i(label, r, i, h, T) with RSA-PSS and SHA-256."""
    entry = make_fingerprint(ROUND, 4, H, T, signing_keys[4])
    assert signature_verifies(public_keys[4], entry[73:], signed_part(ROUND, 4, H, T))


@pytest.mark.parametrize("round_no", [-1, 2**64])
def test_a_round_number_outside_8_bytes_is_a_value_error(round_no):
    """Interface: ValueError on a bad round."""
    with pytest.raises(ValueError):
        fingerprint_signed_bytes(round_no, 1, H, T)


@pytest.mark.parametrize("client_id", [0, 6])
def test_an_id_outside_1_to_5_is_a_value_error(client_id):
    """Interface: ValueError on a bad id."""
    with pytest.raises(ValueError):
        fingerprint_signed_bytes(ROUND, client_id, H, T)


@pytest.mark.parametrize("bad", [b"", bytes(31), bytes(33)])
def test_a_hash_that_is_not_32_bytes_is_a_value_error(bad):
    """Interface: ValueError on a bad length of h or T."""
    with pytest.raises(ValueError):
        fingerprint_signed_bytes(ROUND, 1, bad, T)
    with pytest.raises(ValueError):
        fingerprint_signed_bytes(ROUND, 1, H, bad)


def test_make_fingerprint_refuses_bad_arguments(signing_keys):
    """Interface: the same limits hold when the whole body is built."""
    for round_no, client_id, h, t in [
        (-1, 1, H, T), (ROUND, 6, H, T), (ROUND, 1, H[:31], T), (ROUND, 1, H, T[:31]),
    ]:
        with pytest.raises(ValueError):
            make_fingerprint(round_no, client_id, h, t, signing_keys[1])


# --- accepting an honest list


@pytest.mark.parametrize("own_id", IDS)
def test_an_honest_list_is_accepted_by_every_client(own_id, honest, roster):
    """Section 6 step 3: five entries that agree on h and T pass, and nothing is returned."""
    assert check(honest, honest[own_id], roster, own_id) is None


def test_entries_built_by_the_module_are_accepted(signing_keys, roster):
    """Section 6 step 3: make_fingerprint and check_fingerprint_list fit together."""
    entries = {i: make_fingerprint(ROUND, i, H, T, signing_keys[i]) for i in IDS}
    assert check(entries, entries[OWN], roster) is None


# --- the length of the list


@pytest.mark.parametrize("missing", IDS)
def test_a_list_with_a_missing_entry_is_rejected(missing, honest, roster):
    """Section 13: a missing fingerprint."""
    entries = {i: honest[i] for i in IDS if i != missing}
    with pytest.raises(ProtocolError):
        check(entries, honest[OWN], roster)


def test_an_empty_list_is_rejected(honest, roster):
    """Section 4: the list always holds five entries."""
    with pytest.raises(ProtocolError):
        check({}, honest[OWN], roster)


def test_a_list_that_is_one_byte_short_is_rejected(honest, roster):
    """Section 4: exactly 2285 bytes."""
    with pytest.raises(ProtocolError):
        check({**honest, 5: honest[5][:-1]}, honest[OWN], roster)


@pytest.mark.parametrize("extra", [1, 457])
def test_a_list_with_trailing_bytes_is_rejected(extra, honest, roster):
    """Section 4: exactly 2285 bytes. The five entries in front are all valid."""
    with pytest.raises(ProtocolError):
        check({**honest, 6: honest[5][:extra]}, honest[OWN], roster)


# --- another h or T


@pytest.mark.parametrize("position", OTHERS)
def test_a_validly_signed_different_h_is_rejected(
    position, honest, signing_keys, public_keys, roster
):
    """Section 6 step 3: the h of every client must equal our own h."""
    entry = build_entry(signing_keys[position], position, h=OTHER_HASH)
    signed = signed_part(ROUND, position, OTHER_HASH, T)
    assert signature_verifies(public_keys[position], entry[73:], signed)
    with pytest.raises(ProtocolError):
        check({**honest, position: entry}, honest[OWN], roster)


@pytest.mark.parametrize("position", OTHERS)
def test_a_validly_signed_different_t_is_rejected(
    position, honest, signing_keys, public_keys, roster
):
    """Section 6 step 3: the T of every client must equal our own T."""
    entry = build_entry(signing_keys[position], position, t=OTHER_HASH)
    signed = signed_part(ROUND, position, H, OTHER_HASH)
    assert signature_verifies(public_keys[position], entry[73:], signed)
    with pytest.raises(ProtocolError):
        check({**honest, position: entry}, honest[OWN], roster)


# --- entries in the wrong position


@pytest.mark.parametrize("own_id", IDS)
def test_five_copies_of_our_own_entry_are_rejected(own_id, honest, roster):
    """Section 6: the position rule. Every signature, h and T in this list is valid."""
    copies = {i: honest[own_id] for i in IDS}
    with pytest.raises(ProtocolError):
        check(copies, honest[own_id], roster, own_id)


def test_five_copies_of_our_own_entry_with_changed_ids_are_rejected(honest, roster):
    """Section 6 step 3: the signature is checked under the key of the position."""
    own = honest[OWN]
    copies = {i: own[:8] + bytes([i]) + own[9:] for i in IDS}
    assert copies[OWN] == own
    with pytest.raises(ProtocolError):
        check(copies, own, roster)


def test_an_entry_replaced_by_a_copy_of_another_client_is_rejected(honest, roster):
    """Section 13: client 2 is missing and client 4 appears twice."""
    with pytest.raises(ProtocolError):
        check({**honest, 2: honest[4]}, honest[OWN], roster)


def test_entries_in_swapped_order_are_rejected(honest, roster):
    """Section 4: ids 1 to 5 in order. All five honest entries are present."""
    with pytest.raises(ProtocolError):
        check({**honest, 1: honest[2], 2: honest[1]}, honest[OWN], roster)


# --- replayed and forged entries


def test_an_entry_signed_for_an_earlier_round_is_rejected(honest, signing_keys, roster):
    """Section 13: a replayed fingerprint, here even with the same h and T."""
    replayed = build_entry(signing_keys[2], 2, round_no=ROUND - 1)
    with pytest.raises(ProtocolError):
        check({**honest, 2: replayed}, honest[OWN], roster)


def test_an_earlier_signature_with_the_round_field_updated_is_rejected(
    honest, signing_keys, roster
):
    """Section 6 step 3: the round is part of the signed bytes."""
    replayed = build_entry(signing_keys[2], 2, round_no=ROUND - 1)
    relabelled = ROUND.to_bytes(8, "big") + replayed[8:]
    with pytest.raises(ProtocolError):
        check({**honest, 2: relabelled}, honest[OWN], roster)


@pytest.mark.parametrize("position", OTHERS)
def test_a_forged_signature_is_rejected(position, honest, roster):
    """Section 13: all fields are right and one bit of the signature is wrong."""
    entry = honest[position]
    forged = entry[:-1] + bytes([entry[-1] ^ 1])
    with pytest.raises(ProtocolError):
        check({**honest, position: forged}, honest[OWN], roster)


def test_a_signature_by_a_key_outside_the_roster_is_rejected(honest, outsider_key, roster):
    """DS-5: only the keys of the roster count."""
    with pytest.raises(ProtocolError):
        check({**honest, 2: build_entry(outsider_key, 2)}, honest[OWN], roster)


def test_a_signature_by_another_client_is_rejected(honest, signing_keys, roster):
    """Section 6 step 3: position 2 is verified under roster key 2 and no other."""
    with pytest.raises(ProtocolError):
        check({**honest, 2: build_entry(signing_keys[4], 2)}, honest[OWN], roster)


@pytest.mark.parametrize(
    "start, new_bytes",
    [(0, (ROUND - 1).to_bytes(8, "big")), (8, b"\x04"), (9, OTHER_HASH), (41, OTHER_HASH)],
    ids=["round", "id", "h", "T"],
)
def test_a_changed_field_is_rejected_although_the_signature_verifies(
    start, new_bytes, honest, public_keys, roster
):
    """Section 6 step 3: the fields are compared too, not only the rebuilt signed bytes."""
    entry = honest[2]
    changed = entry[:start] + new_bytes + entry[start + len(new_bytes):]
    assert changed != entry
    assert signature_verifies(public_keys[2], changed[73:], signed_part(ROUND, 2, H, T))
    with pytest.raises(ProtocolError):
        check({**honest, 2: changed}, honest[OWN], roster)


def test_our_own_entry_with_another_valid_signature_is_rejected(
    honest, signing_keys, public_keys, roster
):
    """Section 6 step 3: our own entry must be byte-identical to what we sent."""
    second = build_entry(signing_keys[OWN], OWN)
    assert second != honest[OWN]  # PSS is randomized
    assert signature_verifies(public_keys[OWN], second[73:], signed_part(ROUND, OWN, H, T))
    with pytest.raises(ProtocolError):
        check({**honest, OWN: second}, honest[OWN], roster)


# --- bad arguments of the caller


@pytest.mark.parametrize(
    "round_no, own_id, h, t",
    [(-1, OWN, H, T), (ROUND, 0, H, T), (ROUND, 6, H, T), (ROUND, OWN, H[:31], T),
     (ROUND, OWN, H, T[:31])],
    ids=["round", "id 0", "id 6", "h", "T"],
)
def test_bad_arguments_of_the_caller_are_a_value_error(round_no, own_id, h, t, honest, roster):
    """Interface: ValueError only for the caller's own bad arguments. The list is honest."""
    body = b"".join(honest[i] for i in IDS)
    with pytest.raises(ValueError):
        check_fingerprint_list(body, round_no, own_id, honest[OWN], h, t, roster)
