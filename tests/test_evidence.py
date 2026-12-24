"""Checks signed round messages and evidence records (design specification, section 12a).

The records here are built by hand: two clients sign fingerprints of different round
messages and the server key signs both. A negative test keeps every other signature valid.
"""
from dataclasses import replace

import numpy as np
import pytest

from secagg import params
from secagg.cohort import Cohort
from secagg.errors import ProtocolError
from secagg.evidence import (
    EVIDENCE_BYTES,
    SIGNED_FINGERPRINT_BYTES,
    STATEMENT_BYTES,
    Evidence,
    Statement,
    find_evidence,
    model_signed_bytes,
    parse_evidence,
    sign_model,
    signed_roundmsg_bytes,
    verify_evidence,
    verify_model,
)
from secagg.fingerprints import fingerprint_signed_bytes, make_fingerprint
from secagg.identity import Roster, generate_signing_key, sign, verify

IDS = (1, 2, 3, 4, 5)
ROUND = 0x0102030405060708  # eight different bytes, so a wrong byte order shows
T = bytes(range(32))
OTHER_T = bytes(range(1, 33))
H_A = bytes([0xAA]) * 32
H_B = bytes([0xBB]) * 32
FLIPPED_BITS = [int(n) for n in np.random.default_rng(1).choice(1654 * 8, 60, replace=False)]


@pytest.fixture(scope="module")
def server_key():
    """The signing key of the server, generated once for this file."""
    return generate_signing_key()


@pytest.fixture(scope="module")
def public(server_key):
    return server_key.public_key()


def statement(client_id, h, signing_keys, server_key, round_no=ROUND, t=T):
    """What one client and the server signed."""
    client_signature = sign(
        signing_keys[client_id], fingerprint_signed_bytes(round_no, client_id, h, t)
    )
    return Statement(client_id, h, client_signature, sign_model(round_no, t, h, server_key))


@pytest.fixture(scope="module")
def record(signing_keys, server_key):
    """A genuine record: clients 2 and 4 received different round messages."""
    first = statement(2, H_A, signing_keys, server_key)
    second = statement(4, H_B, signing_keys, server_key)
    return Evidence(ROUND, T, first, second)


def flip_bit(data, position):
    """A copy of data with one bit changed."""
    changed = bytearray(data)
    changed[position // 8] ^= 1 << (position % 8)
    return bytes(changed)


# --- constants


def test_the_sizes_are_those_of_the_layout():
    """Interfaces, evidence.py: the four sizes."""
    assert signed_roundmsg_bytes(Cohort(5)) == 204040
    assert SIGNED_FINGERPRINT_BYTES == 841
    assert STATEMENT_BYTES == 801
    assert EVIDENCE_BYTES == 1654


def test_the_new_constants_of_params():
    """Interfaces, params.py additions."""
    assert params.SERVER_ID == 0
    assert params.LABEL_MODEL == b"secagg/model/v1"
    assert params.EVIDENCE_MAGIC == b"SECAGG-EV-v1"
    assert len(params.EVIDENCE_MAGIC) == 12


# --- the signed round message


def test_the_signed_bytes_are_label_round_key_list_hash_and_fingerprint():
    """Design section 12a: exact byte layout."""
    expected = b"secagg/model/v1" + bytes([1, 2, 3, 4, 5, 6, 7, 8]) + T + H_A
    assert model_signed_bytes(ROUND, T, H_A) == expected


@pytest.mark.parametrize(
    "round_no, t, h",
    [
        (-1, T, H_A),
        (2**64, T, H_A),
        (ROUND, T[:-1], H_A),
        (ROUND, T + b"\x00", H_A),
        (ROUND, T, H_A[:-1]),
        (ROUND, T, H_A + b"\x00"),
    ],
    ids=["round -1", "round 2^64", "short T", "long T", "short h", "long h"],
)
def test_signed_bytes_refuse_a_bad_round_or_length(round_no, t, h):
    """Interfaces, model_signed_bytes: ValueError for a bad round or lengths."""
    with pytest.raises(ValueError):
        model_signed_bytes(round_no, t, h)


def test_a_server_signature_is_384_bytes_and_is_accepted(server_key, public):
    """Interfaces, sign_model and verify_model."""
    signature = sign_model(ROUND, T, H_A, server_key)
    assert len(signature) == 384
    assert verify_model(ROUND, T, H_A, signature, public) is True


def test_a_server_signature_has_the_parameters_of_the_client_signatures(server_key, public):
    """Design section 12a: RSA-PSS with the same parameters as the clients."""
    signature = sign_model(ROUND, T, H_A, server_key)
    assert verify(public, model_signed_bytes(ROUND, T, H_A), signature)


@pytest.mark.parametrize(
    "round_no, t, h",
    [(ROUND + 1, T, H_A), (ROUND, OTHER_T, H_A), (ROUND, T, H_B)],
    ids=["another round", "another T", "another h"],
)
def test_a_server_signature_does_not_hold_for_other_values(server_key, public, round_no, t, h):
    """Design section 12a: the signature covers r, T and h."""
    signature = sign_model(ROUND, T, H_A, server_key)
    assert verify_model(round_no, t, h, signature, public) is False


def test_a_server_signature_does_not_verify_under_another_key(server_key, outsider_key):
    """Interfaces, verify_model."""
    signature = sign_model(ROUND, T, H_A, server_key)
    assert verify_model(ROUND, T, H_A, signature, outsider_key.public_key()) is False


def test_a_server_signature_with_one_bit_changed_is_rejected(server_key, public):
    """Interfaces, verify_model."""
    signature = flip_bit(sign_model(ROUND, T, H_A, server_key), 1000)
    assert verify_model(ROUND, T, H_A, signature, public) is False


@pytest.mark.parametrize("length", [0, 383, 385])
def test_a_server_signature_of_the_wrong_length_is_rejected_without_error(public, length):
    """Interfaces, verify_model: never raises for bytes of any length."""
    assert verify_model(ROUND, T, H_A, bytes(length), public) is False


@pytest.mark.parametrize(
    "round_no, t, h",
    [(-1, T, H_A), (ROUND, T[:-1], H_A), (ROUND, T, H_A + b"\x00")],
    ids=["round -1", "short T", "long h"],
)
def test_verify_model_answers_false_for_invalid_values(public, round_no, t, h):
    """Interfaces, verify_model: False for any invalid input."""
    assert verify_model(round_no, t, h, bytes(384), public) is False


# --- the record on disk


def test_an_encoded_record_has_the_documented_layout(record):
    """Design section 12a: every field at its offset."""
    data = record.encode()
    assert len(data) == 1654
    assert data[0:12] == b"SECAGG-EV-v1"
    assert data[12:20] == ROUND.to_bytes(8, "big")
    assert data[20:52] == T
    for start, part in ((52, record.first), (853, record.second)):
        assert data[start] == part.client_id
        assert data[start + 1 : start + 33] == part.h
        assert data[start + 33 : start + 417] == part.client_signature
        assert data[start + 417 : start + 801] == part.server_signature


def test_parsing_an_encoded_record_gives_an_equal_record(record):
    """Interfaces, parse_evidence."""
    assert parse_evidence(record.encode()) == record


@pytest.mark.parametrize("wrong", ["one byte short", "one byte long", "empty"])
def test_a_record_of_the_wrong_length_is_not_parsed(record, wrong):
    """Interfaces, parse_evidence: ProtocolError for a wrong length."""
    data = record.encode()
    bad = {"one byte short": data[:-1], "one byte long": data + b"\x00", "empty": b""}[wrong]
    with pytest.raises(ProtocolError):
        parse_evidence(bad)


def test_a_record_with_a_wrong_magic_is_not_parsed(record):
    """Interfaces, parse_evidence: ProtocolError for a wrong magic."""
    with pytest.raises(ProtocolError):
        parse_evidence(b"SECAGG-EV-v2" + record.encode()[12:])


@pytest.mark.parametrize("offset", [52, 853], ids=["first", "second"])
@pytest.mark.parametrize("client_id", [0, 8])
def test_a_record_with_an_unknown_client_id_is_not_parsed(record, offset, client_id):
    """Interfaces, parse_evidence: a client id outside 1..7."""
    data = bytearray(record.encode())
    data[offset] = client_id
    with pytest.raises(ProtocolError):
        parse_evidence(bytes(data))


# --- checking a record


def test_a_genuine_record_is_accepted(record, public, roster):
    """Design section 12a: two different h, all four signatures valid."""
    assert verify_evidence(record, public, roster) is True


def test_a_record_with_one_client_twice_is_rejected(
    record, signing_keys, server_key, public, roster
):
    """Interfaces, verify_evidence: the two client ids differ."""
    second = statement(2, H_B, signing_keys, server_key)
    assert verify_evidence(replace(record, second=second), public, roster) is False


def test_a_record_with_equal_fingerprints_is_rejected(
    record, signing_keys, server_key, public, roster
):
    """Interfaces, verify_evidence: the two h differ. All four signatures are valid."""
    second = statement(4, H_A, signing_keys, server_key)
    assert verify_evidence(replace(record, second=second), public, roster) is False


@pytest.mark.parametrize("which", ["first", "second"])
def test_a_client_signature_by_the_wrong_client_is_rejected(
    record, signing_keys, public, roster, which
):
    """DS-17: each client signature verifies with that client's key."""
    part = getattr(record, which)
    forged = sign(signing_keys[3], fingerprint_signed_bytes(ROUND, part.client_id, part.h, T))
    changed = replace(record, **{which: replace(part, client_signature=forged)})
    assert verify_evidence(changed, public, roster) is False


@pytest.mark.parametrize("round_no, t", [(ROUND, OTHER_T), (ROUND - 1, T)], ids=["T", "round"])
def test_a_client_signature_for_another_run_is_rejected(
    record, signing_keys, public, roster, round_no, t
):
    """DS-17: the client signed this round and this key list."""
    old = sign(signing_keys[4], fingerprint_signed_bytes(round_no, 4, H_B, t))
    changed = replace(record, second=replace(record.second, client_signature=old))
    assert verify_evidence(changed, public, roster) is False


@pytest.mark.parametrize("which", ["first", "second"])
def test_a_server_signature_by_another_key_is_rejected(
    record, outsider_key, public, roster, which
):
    """DS-17: both server signatures are needed."""
    part = getattr(record, which)
    forged = sign_model(ROUND, T, part.h, outsider_key)
    changed = replace(record, **{which: replace(part, server_signature=forged)})
    assert verify_evidence(changed, public, roster) is False


def test_swapped_server_signatures_are_rejected(record, public, roster):
    """Interfaces, verify_evidence: each server signature is over its own statement's h."""
    first = replace(record.first, server_signature=record.second.server_signature)
    second = replace(record.second, server_signature=record.first.server_signature)
    assert verify_evidence(replace(record, first=first, second=second), public, roster) is False


@pytest.mark.parametrize("change", [{"round_no": ROUND + 1}, {"t": OTHER_T}], ids=["round", "T"])
def test_a_record_with_a_changed_header_field_is_rejected(record, public, roster, change):
    """Design section 12a: r and T are covered by the signatures."""
    assert verify_evidence(replace(record, **change), public, roster) is False


def test_a_record_is_rejected_if_the_roster_key_is_not_the_signer_s(
    record, public_keys, outsider_key, public
):
    """Interfaces, verify_evidence: the roster decides whose signature counts."""
    other = Roster({**public_keys, 4: outsider_key.public_key()})
    assert verify_evidence(record, public, other) is False


@pytest.mark.parametrize("position", FLIPPED_BITS)
def test_a_record_with_one_bit_changed_is_rejected(record, public, roster, position):
    """Design section 12a: parsing or checking rejects every damaged record."""
    data = flip_bit(record.encode(), position)
    try:
        damaged = parse_evidence(data)
    except ProtocolError:
        return
    assert verify_evidence(damaged, public, roster) is False


# --- finding a record in a fingerprint list

OWN = 3


def entry(client_id, h, signing_keys, server_key, round_no=ROUND, t=T):
    """A fingerprint body and the server signature that belongs to it."""
    body = make_fingerprint(round_no, client_id, h, t, signing_keys[client_id])
    return body, sign_model(round_no, t, h, server_key)


@pytest.fixture(scope="module")
def equal_entries(signing_keys, server_key):
    """Five genuine entries with the same fingerprint."""
    return [entry(i, H_A, signing_keys, server_key) for i in IDS]


def with_entry(entries, client_id, new):
    """A copy of the list with the entry of one client replaced."""
    changed = list(entries)
    changed[client_id - 1] = new
    return changed


def find(entries, public, roster):
    return find_evidence(ROUND, OWN, entries, public, roster)


def test_equal_fingerprints_give_no_evidence(equal_entries, public, roster):
    """Interfaces, find_evidence: None if there is no differing entry."""
    assert find(equal_entries, public, roster) is None


@pytest.mark.parametrize("other", [1, 2, 4, 5])
def test_a_differing_entry_gives_evidence_with_the_own_statement_first(
    equal_entries, signing_keys, server_key, public, roster, other
):
    """Design section 12a: the own statement and the differing one."""
    entries = with_entry(equal_entries, other, entry(other, H_B, signing_keys, server_key))
    found = find(entries, public, roster)
    assert found.round_no == ROUND
    assert found.t == T
    assert found.first.client_id == OWN
    assert found.first.h == H_A
    assert found.second.client_id == other
    assert found.second.h == H_B
    assert verify_evidence(found, public, roster) is True


def test_the_lowest_differing_position_is_chosen(
    equal_entries, signing_keys, server_key, public, roster
):
    """Interfaces, find_evidence: positions are examined in ascending order."""
    entries = equal_entries
    for other in (5, 2, 4):
        entries = with_entry(entries, other, entry(other, H_B, signing_keys, server_key))
    assert find(entries, public, roster).second.client_id == 2


@pytest.mark.parametrize("which", ["server signature", "client signature"])
def test_a_differing_entry_with_an_invalid_signature_is_ignored(
    equal_entries, signing_keys, server_key, public, roster, which
):
    """DS-17: a record needs all four signatures."""
    body, server_signature = entry(4, H_B, signing_keys, server_key)
    if which == "server signature":
        server_signature = flip_bit(server_signature, 100)
    else:
        body = flip_bit(body, 8 * 456)
    entries = with_entry(equal_entries, 4, (body, server_signature))
    assert find(entries, public, roster) is None


@pytest.mark.parametrize("field, offset", [("round", 7), ("id", 8), ("T", 41)])
def test_a_differing_entry_with_a_wrong_field_is_ignored(
    equal_entries, signing_keys, server_key, public, roster, field, offset
):
    """Interfaces, find_evidence: round, id and T fields must match. Signatures stay valid."""
    body, server_signature = entry(4, H_B, signing_keys, server_key)
    entries = with_entry(equal_entries, 4, (flip_bit(body, 8 * offset), server_signature))
    assert find(entries, public, roster) is None


def test_a_differing_entry_signed_for_another_key_list_is_ignored(
    equal_entries, signing_keys, server_key, public, roster
):
    """Design section 12a: the entry has the same T."""
    other = entry(4, H_B, signing_keys, server_key, t=OTHER_T)
    assert find(with_entry(equal_entries, 4, other), public, roster) is None


@pytest.mark.parametrize("count", [4, 6])
def test_find_evidence_needs_five_entries(equal_entries, public, roster, count):
    """Interfaces, find_evidence: ValueError unless there are five pairs."""
    with pytest.raises(ValueError):
        find((equal_entries * 2)[:count], public, roster)


@pytest.mark.parametrize(
    "body_length, signature_length", [(456, 384), (458, 384), (457, 383), (457, 385)]
)
def test_find_evidence_refuses_an_entry_of_the_wrong_length(
    equal_entries, public, roster, body_length, signature_length
):
    """Interfaces, find_evidence: pairs of 457 and 384 bytes."""
    bad = (bytes(body_length), bytes(signature_length))
    with pytest.raises(ValueError):
        find(with_entry(equal_entries, 4, bad), public, roster)


@pytest.mark.parametrize("seed", range(50))
def test_random_entries_give_no_evidence_and_no_error(equal_entries, public, roster, seed):
    """Interfaces, find_evidence: it never raises because of the contents of the entries."""
    rng = np.random.default_rng(seed)
    entries = [(rng.bytes(457), rng.bytes(384)) for _ in IDS]
    if seed % 2:
        # Keep the own entry genuine, so the other positions are really examined.
        entries[OWN - 1] = equal_entries[OWN - 1]
    assert find(entries, public, roster) is None
