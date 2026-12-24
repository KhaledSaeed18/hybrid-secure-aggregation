"""The cryptography of dropout recovery: recovery.py (design specification, section 12b).

Each negative test changes one thing in an otherwise valid message.
"""
import hashlib
import hmac
import os

import numpy as np
import pytest
from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from secagg import recovery as rec
from secagg.errors import ProtocolError
from secagg.group15 import G, P, Q
from secagg.identity import sign, verify
from secagg.kex import _dh_numbers, dh_public_bytes, new_dh_key, shared_secret
from secagg.masks import derive_mask_key, mask_vector
from secagg.shamir import combine, split
from secagg.cohort import Cohort

FIVE = Cohort(5)  # the default number of clients

IDS = (1, 2, 3, 4, 5)
ROUND = 0x0102030405060708
R = ROUND.to_bytes(8, "big")
T = hashlib.sha256(b"key list").digest()


def hkdf(secret, info):
    """HKDF (RFC 5869) without salt, one block, written out."""
    return hmac.digest(hmac.digest(bytes(32), secret, "sha256"), info + b"\x01", "sha256")


def key_with_exponent(x):
    public = dh.DHPublicNumbers(pow(G, x, P), _dh_numbers())
    return dh.DHPrivateNumbers(x, public).private_key()


@pytest.fixture(scope="module")
def mask_keys():
    return {i: new_dh_key() for i in IDS}


@pytest.fixture(scope="module")
def channel_keys():
    return {i: new_dh_key() for i in IDS}


@pytest.fixture(scope="module")
def cpubs(channel_keys):
    return {i: dh_public_bytes(channel_keys[i]) for i in IDS}


@pytest.fixture(scope="module")
def adverts(mask_keys, channel_keys, signing_keys):
    return {i: rec.make_advert2(ROUND, i, mask_keys[i], channel_keys[i], signing_keys[i])
            for i in IDS}


def join(entries):
    return b"".join(entries[i] for i in IDS)


def signed_advert(i, pub, cpub, key, round_no=ROUND, label=b"secagg/kex2/v1"):
    """An advert from the formula of the design, with any values."""
    fields = round_no.to_bytes(8, "big") + bytes([i]) + pub + cpub
    return fields + sign(key, label + fields)


# --- the key advert and T


def test_the_advert_has_the_documented_layout(adverts, mask_keys, channel_keys, public_keys):
    """Section 12b: r, i, pub, cpub, signature: 1,161 bytes."""
    advert = adverts[2]
    pub, cpub = dh_public_bytes(mask_keys[2]), dh_public_bytes(channel_keys[2])
    assert len(advert) == 1161
    assert advert[:777] == R + b"\x02" + pub + cpub
    assert verify(public_keys[2], b"secagg/kex2/v1" + advert[:777], advert[777:])
    assert rec.advert2_public_values(advert) == (pub, cpub)


def test_a_correct_key_list_gives_both_values_of_every_client(adverts, roster):
    """Section 12b: the checks of section 6, step 1 apply to both public values."""
    pubs, cpubs = rec.check_key_list2(join(adverts), ROUND, 3, adverts[3], roster)
    assert pubs == {i: adverts[i][9:393] for i in IDS}
    assert cpubs == {i: adverts[i][393:777] for i in IDS}


def test_t_is_the_documented_hash(adverts):
    """Section 12b: the formula of T."""
    pubs = {i: adverts[i][9:393] for i in IDS}
    cpubs = {i: adverts[i][393:777] for i in IDS}
    data = b"".join(bytes([i]) + pubs[i] + cpubs[i] for i in IDS)
    expected = hashlib.sha256(b"secagg/keys2/v1" + R + data).digest()
    assert rec.key_list_hash2(ROUND, pubs, cpubs, FIVE) == expected


@pytest.mark.parametrize("value", [0, 1, P - 1, P])
@pytest.mark.parametrize("which", ["mask", "channel"])
def test_a_signed_public_value_out_of_range_is_refused(
        adverts, roster, signing_keys, value, which):
    """Section 12b: the range check, for each of the two values. The signature is valid."""
    good = adverts[4][9:393]
    bad = value.to_bytes(384, "big")
    pair = (bad, good) if which == "mask" else (good, bad)
    changed = adverts | {4: signed_advert(4, *pair, signing_keys[4])}
    with pytest.raises(ProtocolError, match="range"):
        rec.check_key_list2(join(changed), ROUND, 1, adverts[1], roster)


@pytest.mark.parametrize("case", ["label", "round", "id", "signer", "own"])
def test_a_wrong_advert_is_refused(adverts, roster, signing_keys, outsider_key, case):
    """Section 12b: labels, round, position, signature, own entry."""
    pub, cpub = adverts[4][9:393], adverts[4][393:777]
    entry, reason = {
        "label": (signed_advert(4, pub, cpub, signing_keys[4], label=b"secagg/kex/v1"),
                  "signature"),
        "round": (signed_advert(4, pub, cpub, signing_keys[4], round_no=ROUND - 1), "round"),
        "id": (adverts[5], "another id"),
        "signer": (signed_advert(4, pub, cpub, outsider_key), "signature"),
        "own": (signed_advert(4, pub, cpub, signing_keys[4]), "our own"),
    }[case]
    own_id = 4 if case == "own" else 1
    with pytest.raises(ProtocolError, match=reason):
        rec.check_key_list2(join(adverts | {4: entry}), ROUND, own_id, adverts[own_id], roster)


# --- the encrypted shares


@pytest.fixture(scope="module")
def sent(mask_keys, channel_keys, cpubs):
    """(seeds, share pairs of each sender, SHARES bodies) of one round."""
    seeds = {i: os.urandom(32) for i in IDS}
    pairs = {i: rec.share_secrets(mask_keys[i], seeds[i], FIVE) for i in IDS}
    bodies = {i: rec.seal_shares(ROUND, i, pairs[i], channel_keys[i], cpubs, T, FIVE) for i in IDS}
    return seeds, pairs, bodies


def test_a_share_pair_holds_the_exponent_first_and_then_the_seed(mask_keys, sent):
    """Section 12b: share of x_i, then share of b_i."""
    seeds, pairs, _ = sent
    x = combine({j: pairs[2][j][:384] for j in (1, 3, 5)}, FIVE)
    b = combine({j: pairs[2][j][384:] for j in (2, 4, 5)}, FIVE)
    assert x == mask_keys[2].private_numbers().x % Q
    assert b == int.from_bytes(seeds[2], "big")


def test_the_two_secrets_use_independent_polynomials(monkeypatch):
    """Section 12b: with shared coefficients the two shares would differ by a constant."""
    pairs = rec.share_secrets(new_dh_key(), os.urandom(32), FIVE)
    differences = {
        (int.from_bytes(p[:384], "big") - int.from_bytes(p[384:], "big")) % Q
        for p in pairs.values()}
    assert len(differences) == 5


def test_every_client_opens_the_shares_the_others_sent(channel_keys, cpubs, sent):
    """Section 12b, step 1b: sizes, order and content."""
    _, pairs, bodies = sent
    assert {len(body) for body in bodies.values()} == {3193}
    lists = rec.build_share_lists(ROUND, bodies, FIVE)
    for receiver in IDS:
        assert len(lists[receiver]) == 3192
        opened = rec.open_share_list(lists[receiver], ROUND, receiver, channel_keys[receiver],
                                     cpubs, T, FIVE)
        assert opened == {i: pairs[i][receiver] for i in IDS if i != receiver}


def test_an_entry_can_be_opened_from_the_formulas_of_the_design(channel_keys, cpubs, sent):
    """Section 12b: ck_ij, the nonce in front and the associated data."""
    _, pairs, bodies = sent
    entry = bodies[4][9 + 796:9 + 2 * 796]  # sender 4, second receiver: client 2
    name = b"secagg/share/v1" + R + b"\x04\x02"
    key = hkdf(shared_secret(channel_keys[2], cpubs[4]), name)
    assert AESGCM(key).decrypt(entry[:12], entry[12:], name + T) == pairs[4][2]


def test_the_two_directions_of_a_pair_have_different_keys(channel_keys, cpubs):
    """DS-19: one channel key encrypts one message."""
    secret = shared_secret(channel_keys[1], cpubs[2])
    keys = {rec.derive_channel_key(secret, r, i, j)
            for r in (ROUND, ROUND + 1) for i, j in ((1, 2), (2, 1))}
    assert len(keys) == 4


# With the key held fixed, only the associated data can notice a move.
@pytest.mark.parametrize("change", [
    {"round_no": ROUND + 1}, {"sender": 3}, {"receiver": 3}, {"t": hashlib.sha256(b"x").digest()},
], ids=["round", "sender", "receiver", "run"])
def test_a_moved_entry_fails_the_tag_even_under_the_same_key(change):
    """Section 12b: the associated data names the round, both ends and T."""
    key = os.urandom(32)
    place = {"round_no": ROUND, "sender": 1, "receiver": 2, "t": T}
    pair = bytes(768)
    entry = rec.seal_pair(key, **place, pair=pair)
    assert rec.open_pair(key, **place, entry=entry) == pair
    with pytest.raises(ProtocolError, match="authentication"):
        rec.open_pair(key, **(place | change), entry=entry)


@pytest.mark.parametrize("position", [0, 11, 12, 400, 779, 780, 795])
def test_one_changed_bit_in_an_entry_is_noticed(channel_keys, cpubs, sent, position):
    """Section 12b: nonce, ciphertext and tag are all covered."""
    body = bytearray(rec.build_share_lists(ROUND, sent[2], FIVE)[5])
    body[8 + 796 + position] ^= 1
    with pytest.raises(ProtocolError, match="client 2 fail authentication"):
        rec.open_share_list(bytes(body), ROUND, 5, channel_keys[5], cpubs, T, FIVE)


def test_two_swapped_entries_are_noticed(channel_keys, cpubs, sent):
    """Section 12b: an entry cannot be moved to another pair."""
    body = rec.build_share_lists(ROUND, sent[2], FIVE)[5]
    swapped = body[:8] + body[804:1600] + body[8:804] + body[1600:]
    with pytest.raises(ProtocolError, match="authentication"):
        rec.open_share_list(swapped, ROUND, 5, channel_keys[5], cpubs, T, FIVE)


@pytest.mark.parametrize("which", [0, 1], ids=["share of x", "share of b"])
def test_a_client_refuses_a_correctly_encrypted_share_that_is_not_below_q(
        channel_keys, cpubs, sent, which):
    """Section 12b: rejected by a client. The tag is valid here."""
    pairs = dict(sent[1][1])
    good = pairs[2]
    bad = Q.to_bytes(384, "big")
    pairs[2] = bad + good[384:] if which == 0 else good[:384] + bad
    bodies = sent[2] | {1: rec.seal_shares(ROUND, 1, pairs, channel_keys[1], cpubs, T, FIVE)}
    with pytest.raises(ProtocolError, match="range"):
        rec.open_share_list(rec.build_share_lists(ROUND, bodies, FIVE)[2], ROUND, 2,
                            channel_keys[2], cpubs, T, FIVE)


# --- the self mask


def test_the_self_mask_is_the_documented_keystream():
    """Section 12b: kb_i and self_i."""
    seed = os.urandom(32)
    expected = mask_vector(hkdf(seed, b"secagg/self/v1" + R + b"\x03"))
    assert np.array_equal(rec.self_mask(seed, ROUND, 3), expected)


def test_the_self_mask_depends_on_seed_round_and_client():
    """Section 12b: the info of kb_i."""
    seed = os.urandom(32)
    masks = {rec.self_mask(*args).tobytes() for args in [
        (seed, ROUND, 3), (seed, ROUND, 4), (seed, ROUND + 1, 3), (os.urandom(32), ROUND, 3)]}
    assert len(masks) == 4


# --- the survivor list and the request


ALL = b"\x01" * 5
FOUR = b"\x01\x01\x00\x01\x01"


@pytest.mark.parametrize("flags", [ALL, FOUR, b"\x01\x01\x00\x00\x01"])
def test_a_correct_survivor_list_is_accepted(flags):
    """Section 12b, step 5: three, four or five survivors."""
    assert rec.check_survivors(R + flags, ROUND, 1, FIVE) == flags


@pytest.mark.parametrize("body, reason", [
    (R + b"\x00\x01\x01\x01\x01", "leaves us out"),
    (R + b"\x01\x01\x00\x00\x00", "too few"),
    (R + b"\x01\x01\x01\x01\x02", "neither"),
    ((ROUND + 1).to_bytes(8, "big") + ALL, "another round"),
    (R + ALL + b"\x01", "length"),
    (R + ALL[:4], "length"),
])
def test_a_wrong_survivor_list_is_refused(body, reason):
    """Section 12b, step 5: own flag, threshold, values, round, length."""
    with pytest.raises(ProtocolError, match=reason):
        rec.check_survivors(body, ROUND, 1, FIVE)


def signature_of(i, signing_keys, flags=FOUR, t=T, round_no=ROUND):
    """The survivor signature from the formula of the design."""
    message = b"secagg/alive/v1" + round_no.to_bytes(8, "big") + t + flags
    return sign(signing_keys[i], message)


@pytest.fixture(scope="module")
def signatures(signing_keys):
    return {i: signature_of(i, signing_keys) for i in (1, 2, 4, 5)}


def check(slots, own, roster, flags=FOUR, round_no=ROUND):
    body = round_no.to_bytes(8, "big") + flags + b"".join(slots.get(i, bytes(384)) for i in IDS)
    rec.check_unmask_request(body, ROUND, 1, FOUR, own, T, roster)


def test_a_request_with_three_or_four_signatures_is_accepted(signatures, roster):
    """Section 12b, step 6."""
    check(signatures, signatures[1], roster)
    check({i: signatures[i] for i in (1, 4, 5)}, signatures[1], roster)


def test_a_signature_of_a_client_outside_the_list_is_refused(signatures, signing_keys, roster):
    """Section 12b, step 6: client 3 has flag 0, so its slot must be empty, even when the
    signature in it is genuine and four others are valid."""
    slots = dict(signatures) | {3: signature_of(3, signing_keys)}
    with pytest.raises(ProtocolError, match="not in the survivor list"):
        check(slots, signatures[1], roster)


def test_a_request_with_two_signatures_is_refused(signatures, roster):
    """DS-21: at least three clients signed the list."""
    with pytest.raises(ProtocolError, match="too few"):
        check({i: signatures[i] for i in (1, 4)}, signatures[1], roster)


def test_a_signature_in_the_slot_of_another_client_is_refused(signatures, roster):
    """Section 12b, step 6: a slot is checked with the roster key of its position."""
    # Slot 2 belongs to a survivor, so only the key of the position can refuse it.
    with pytest.raises(ProtocolError, match="client 2 is invalid"):
        check(signatures | {2: signatures[1]}, signatures[1], roster)


@pytest.mark.parametrize("change", [
    {"flags": ALL}, {"t": hashlib.sha256(b"x").digest()}, {"round_no": ROUND - 1},
], ids=["flags", "run", "round"])
def test_a_genuine_signature_on_something_else_is_refused(
        signatures, signing_keys, roster, change):
    """DS-21: the client builds the signed bytes from its own r, T and flags."""
    other = signature_of(4, signing_keys, **change)
    with pytest.raises(ProtocolError, match="client 4 is invalid"):
        check(signatures | {4: other}, signatures[1], roster)


def test_a_forged_signature_is_refused_even_when_three_others_are_valid(
        signatures, outsider_key, roster):
    """Section 12b, step 6: neither zeros nor valid is an error."""
    forged = signature_of(5, {5: outsider_key})
    with pytest.raises(ProtocolError, match="client 5 is invalid"):
        check(signatures | {5: forged}, signatures[1], roster)


def test_another_valid_signature_in_our_own_slot_is_refused(signatures, signing_keys, roster):
    """Section 12b, step 6: exactly the signature that we sent."""
    second = signature_of(1, signing_keys)
    assert second != signatures[1]
    with pytest.raises(ProtocolError, match="our own"):
        check(signatures | {1: second}, signatures[1], roster)


def test_changed_flags_and_another_round_are_refused(signatures, roster):
    """Section 12b, step 6: the flags are the ones we signed."""
    with pytest.raises(ProtocolError, match="another survivor list"):
        check(signatures, signatures[1], roster, flags=ALL)
    with pytest.raises(ProtocolError, match="another round"):
        check(signatures, signatures[1], roster, round_no=ROUND + 1)


@pytest.mark.parametrize("flags", [ALL, FOUR, b"\x00\x01\x01\x01\x00"])
def test_the_release_holds_one_share_for_each_client_and_never_both(sent, flags):
    """DS-20: the seed share for flag 1, the key share for flag 0."""
    held = {i: sent[1][i][2] for i in IDS}
    body = rec.release_shares(ROUND, 2, flags, held, FIVE)
    assert len(body) == 1929
    assert body[:9] == R + b"\x02"
    for k, i in enumerate(IDS):
        key_share, seed_share = held[i][:384], held[i][384:]
        slot = body[9 + 384 * k:9 + 384 * (k + 1)]
        assert slot == (seed_share if flags[k] else key_share)
        assert (key_share if flags[k] else seed_share) not in body


# --- what the server rebuilds


def test_the_server_rebuilds_the_seed_the_exponent_and_the_secret(mask_keys, sent):
    """Section 12b, step 7."""
    seeds, pairs, _ = sent
    pubs = {i: dh_public_bytes(mask_keys[i]) for i in IDS}
    assert rec.rebuild_seed({j: pairs[1][j][384:] for j in (2, 3, 5)}, FIVE) == seeds[1]
    x = rec.rebuild_exponent({j: pairs[4][j][:384] for j in (1, 2, 5)}, pubs[4], FIVE)
    assert rec.secret_from_exponent(x, pubs[1]) == shared_secret(mask_keys[1], pubs[4])


def test_a_rebuilt_exponent_must_match_the_public_value(mask_keys, sent):
    """DS-22, with exactly three shares, so the comparison of shares cannot notice."""
    shares = {j: sent[1][4][j][:384] for j in (1, 2, 5)}
    changed = (int.from_bytes(shares[1], "big") ^ 1).to_bytes(384, "big")
    with pytest.raises(ProtocolError, match="public value"):
        rec.rebuild_exponent(shares | {1: changed}, dh_public_bytes(mask_keys[4]), FIVE)


def test_a_rebuilt_seed_must_be_below_2_to_the_256():
    """DS-22, at the limit and with exactly three shares."""
    largest = split(2**256 - 1, FIVE)
    assert rec.rebuild_seed({i: largest[i] for i in (1, 2, 3)}, FIVE) == b"\xff" * 32
    over = split(2**256, FIVE)
    with pytest.raises(ProtocolError, match="range"):
        rec.rebuild_seed({i: over[i] for i in (1, 2, 3)}, FIVE)


def test_a_seed_with_leading_zero_bytes_keeps_its_32_bytes():
    """Section 12b, step 7: fixed widths."""
    seed = bytes(3) + b"\x07" * 29
    shares = split(int.from_bytes(seed, "big"), FIVE)
    assert rec.rebuild_seed({i: shares[i] for i in (1, 3, 5)}, FIVE) == seed


def exponent_with_short_secret(peer_x):
    """An exponent whose DH secret with the peer begins with a zero byte. About 256 steps."""
    peer_pub = pow(G, peer_x, P)
    x = 2**270
    secret = pow(peer_pub, x, P)
    while secret >> (8 * 383):
        x += 1
        secret = secret * peer_pub % P
    return x, secret


def test_a_dh_secret_with_a_leading_zero_byte_gives_the_same_mask(mask_keys):
    """Section 12b, step 7: 384 bytes. A shorter encoding would give another mask."""
    peer = mask_keys[1]
    x, number = exponent_with_short_secret(peer.private_numbers().x)
    secret = rec.secret_from_exponent(x, dh_public_bytes(peer))
    assert len(secret) == 384 and secret[0] == 0
    own = key_with_exponent(x)
    assert secret == shared_secret(peer, dh_public_bytes(own))
    assert derive_mask_key(secret, ROUND, 1, 3, None) == hkdf(
        number.to_bytes(384, "big"), b"secagg/mask/v1" + R + b"\x01\x03\x00")
    short = hkdf(secret.lstrip(b"\x00"), b"secagg/mask/v1" + R + b"\x01\x03\x00")
    assert short != derive_mask_key(secret, ROUND, 1, 3, None)
