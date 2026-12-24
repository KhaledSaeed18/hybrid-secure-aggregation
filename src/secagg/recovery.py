"""Dropout recovery: the cryptography of the optional extension (specification, section 12b).

Every client shares two secrets of the round among all clients: its mask exponent x_i and the
seed b_i of an extra mask, the self mask. If a client disappears, t survivors are enough to let
the server remove exactly the masks that are in the way, with t the threshold of the cohort
(DS-29: 3 for four or five clients, 4 for six or seven; with three clients nobody may be missing).

The state machines in client.py and server.py decide when a step happens. This module holds
what is computed in it. The protocol follows Bonawitz et al. (ACM CCS 2017).
"""

import hashlib
import os

import numpy as np
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import dh, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from secagg.cohort import Cohort
from secagg.errors import ProtocolError
from secagg.group15 import G, P, Q
from secagg.identity import Roster, sign, verify
from secagg.kex import decode_public_value, dh_public_bytes, encode_id, shared_secret
from secagg.masks import derive_key, derive_mask_key, mask_vector
from secagg.params import (
    DH_BYTES,
    GCM_NONCE_BYTES,
    GCM_TAG_BYTES,
    HASH_BYTES,
    LABEL_ALIVE,
    LABEL_KEX2,
    LABEL_KEYS2,
    LABEL_SELF,
    LABEL_SHARE,
    MAX_CLIENTS,
    MIN_CLIENTS,
    SEED_BYTES,
    SHARE_BYTES,
    SIG_BYTES,
)
from secagg.shamir import check_share, combine, split
from secagg.wire import ID_BYTES, ROUND_BYTES, pack_round, split_evenly

ADVERT2_BYTES = ROUND_BYTES + ID_BYTES + DH_BYTES + DH_BYTES + SIG_BYTES  # 1,161
PAIR_BYTES = SHARE_BYTES + SHARE_BYTES  # share of x_i, then share of b_i: 768
SHARE_ENTRY_BYTES = GCM_NONCE_BYTES + PAIR_BYTES + GCM_TAG_BYTES  # 796


# --- message sizes (section 4). The numbers in the comments are those for five clients.


def shares_bytes(cohort: Cohort) -> int:
    """SHARES: round, id, one entry for each other client. 9 + 796 (n - 1): 3,193."""
    return ROUND_BYTES + ID_BYTES + (cohort.n - 1) * SHARE_ENTRY_BYTES


def share_list_bytes(cohort: Cohort) -> int:
    """SHARE_LIST: round, one entry from each other client. 8 + 796 (n - 1): 3,192."""
    return ROUND_BYTES + (cohort.n - 1) * SHARE_ENTRY_BYTES


def survivors_bytes(cohort: Cohort) -> int:
    """SURVIVORS: round and one flag per client. 8 + n: 13."""
    return ROUND_BYTES + cohort.n


def survivor_sig_bytes(cohort: Cohort) -> int:
    """SURVIVOR_SIG: round, id, flags, signature. 393 + n: 398."""
    return ROUND_BYTES + ID_BYTES + cohort.n + SIG_BYTES


def unmask_request_bytes(cohort: Cohort) -> int:
    """UNMASK_REQUEST: round, flags, one signature slot per client. 8 + 385 n: 1,933."""
    return ROUND_BYTES + cohort.n + cohort.n * SIG_BYTES


def unmask_shares_bytes(cohort: Cohort) -> int:
    """UNMASK_SHARES: round, id, one share per client. 9 + 384 n: 1,929."""
    return ROUND_BYTES + ID_BYTES + cohort.n * SHARE_BYTES


NO_SIGNATURE = bytes(SIG_BYTES)  # the slot of a client that did not sign


# --- step 1: the key advert with two public values


def advert2_signed_bytes(round_no: int, client_id: int, pub: bytes, cpub: bytes) -> bytes:
    """Return the bytes that an advert with two public values signs.

    Its own label keeps the signature from being valid in a round without recovery.
    """
    if len(pub) != DH_BYTES or len(cpub) != DH_BYTES:
        raise ValueError(f"a DH public value must have {DH_BYTES} bytes")
    return LABEL_KEX2 + pack_round(round_no) + encode_id(client_id) + pub + cpub


def make_advert2(
    round_no: int,
    client_id: int,
    mask_key: dh.DHPrivateKey,
    channel_key: dh.DHPrivateKey,
    signing_key: rsa.RSAPrivateKey,
) -> bytes:
    """Build the KEY_ADVERT body: round, id, both public values, signature."""
    pub, cpub = dh_public_bytes(mask_key), dh_public_bytes(channel_key)
    signature = sign(signing_key, advert2_signed_bytes(round_no, client_id, pub, cpub))
    return pack_round(round_no) + encode_id(client_id) + pub + cpub + signature


def advert2_public_values(body: bytes) -> tuple[bytes, bytes]:
    """Return (mask public value, channel public value) of an advert. No signature check."""
    if len(body) != ADVERT2_BYTES:
        raise ProtocolError("a key advert has the wrong length")
    start = ROUND_BYTES + ID_BYTES
    return body[start : start + DH_BYTES], body[start + DH_BYTES : -SIG_BYTES]


def check_key_list2(
    body: bytes, round_no: int, own_id: int, own_advert: bytes, roster: Roster
) -> tuple[dict[int, bytes], dict[int, bytes]]:
    """Check a KEY_LIST body and return (mask, channel) public values by client id.

    The rules are those of kex.check_key_list, for both public values of each entry. The
    number of entries comes from our own roster (DS-28).
    """
    cohort = roster.cohort
    cohort.check_id(own_id)
    if len(body) != cohort.n * ADVERT2_BYTES:
        raise ProtocolError("the key list has the wrong length")

    pubs, cpubs = {}, {}
    for j, entry in zip(cohort.ids, split_evenly(body, ADVERT2_BYTES)):
        if entry[ROUND_BYTES : ROUND_BYTES + ID_BYTES] != encode_id(j):
            raise ProtocolError(f"key list position {j} holds another id")
        if entry[:ROUND_BYTES] != pack_round(round_no):
            raise ProtocolError(f"the key advert of client {j} is for another round")
        pub, cpub = advert2_public_values(entry)
        decode_public_value(pub)  # both raise if the value is out of range
        decode_public_value(cpub)
        # As everywhere, the signed bytes are built here from what we expect.
        signed = advert2_signed_bytes(round_no, j, pub, cpub)
        if not verify(roster.public_key(j), signed, entry[-SIG_BYTES:]):
            raise ProtocolError(f"the key advert of client {j} has an invalid signature")
        if j == own_id and entry != own_advert:
            raise ProtocolError("our own key advert was changed")
        pubs[j], cpubs[j] = pub, cpub
    return pubs, cpubs


def key_list_hash2(
    round_no: int, pubs: dict[int, bytes], cpubs: dict[int, bytes], cohort: Cohort
) -> bytes:
    """Compute T for a round with recovery: the hash of both public values of every client."""
    if set(pubs) != set(cohort.ids) or set(cpubs) != set(cohort.ids):
        raise ValueError(f"the public values of exactly the clients 1 to {cohort.n} are needed")
    data = LABEL_KEYS2 + pack_round(round_no)
    for j in cohort.ids:
        if len(pubs[j]) != DH_BYTES or len(cpubs[j]) != DH_BYTES:
            raise ValueError(f"a DH public value must have {DH_BYTES} bytes")
        data += encode_id(j) + pubs[j] + cpubs[j]
    return hashlib.sha256(data).digest()


# --- step 1b: the encrypted shares


def _pair_info(round_no: int, sender: int, receiver: int) -> bytes:
    """Name one direction of one pair in one round."""
    if sender == receiver:
        raise ValueError("a channel needs two different clients")
    return LABEL_SHARE + pack_round(round_no) + encode_id(sender) + encode_id(receiver)


def derive_channel_key(secret: bytes, round_no: int, sender: int, receiver: int) -> bytes:
    """Derive the AES-256 key for the one message from sender to receiver.

    DS-19: unlike in a mask key the ids are not sorted, so the two directions of a pair have
    different keys and each key encrypts a single message.
    """
    if len(secret) != DH_BYTES:
        raise ValueError(f"the DH secret must have {DH_BYTES} bytes")
    return derive_key(secret, _pair_info(round_no, sender, receiver))


def _associated_data(round_no: int, sender: int, receiver: int, t: bytes) -> bytes:
    """Bind an entry to its round, both ends and the key list of this run."""
    if len(t) != HASH_BYTES:
        raise ValueError(f"T must have {HASH_BYTES} bytes")
    return _pair_info(round_no, sender, receiver) + t


def seal_pair(
    channel_key: bytes, round_no: int, sender: int, receiver: int, t: bytes, pair: bytes
) -> bytes:
    """Encrypt the two shares for one receiver: nonce, ciphertext, tag (796 bytes)."""
    if len(pair) != PAIR_BYTES:
        raise ValueError(f"a share pair must have {PAIR_BYTES} bytes")
    # The key is used once, so even a fixed nonce would be safe. A random one costs nothing.
    nonce = os.urandom(GCM_NONCE_BYTES)
    return nonce + AESGCM(channel_key).encrypt(
        nonce, pair, _associated_data(round_no, sender, receiver, t)
    )


def open_pair(
    channel_key: bytes, round_no: int, sender: int, receiver: int, t: bytes, entry: bytes
) -> bytes:
    """Decrypt an entry. A changed or moved one fails the tag check: ProtocolError."""
    if len(entry) != SHARE_ENTRY_BYTES:
        raise ProtocolError("a share entry has the wrong length")
    nonce, ciphertext = entry[:GCM_NONCE_BYTES], entry[GCM_NONCE_BYTES:]
    try:
        return AESGCM(channel_key).decrypt(
            nonce, ciphertext, _associated_data(round_no, sender, receiver, t)
        )
    except InvalidTag:
        raise ProtocolError(f"the shares from client {sender} fail authentication") from None


def share_secrets(mask_key: dh.DHPrivateKey, seed: bytes, cohort: Cohort) -> dict[int, bytes]:
    """Split x_i and b_i and return the share pair for each client, our own included."""
    if len(seed) != SEED_BYTES:
        raise ValueError(f"the seed must have {SEED_BYTES} bytes")
    key_shares = split(mask_key.private_numbers().x % Q, cohort)
    seed_shares = split(int.from_bytes(seed, "big"), cohort)
    return {j: key_shares[j] + seed_shares[j] for j in cohort.ids}


def seal_shares(
    round_no: int,
    own_id: int,
    pairs: dict[int, bytes],
    channel_key: dh.DHPrivateKey,
    cpubs: dict[int, bytes],
    t: bytes,
    cohort: Cohort,
) -> bytes:
    """Build the SHARES body: round, id, one entry for each other client in id order."""
    cohort.check_id(own_id)
    body = pack_round(round_no) + encode_id(own_id)
    for j in cohort.ids:
        if j != own_id:
            # DS-18: only the channel key is used here, because the server may rebuild x_i.
            key = derive_channel_key(shared_secret(channel_key, cpubs[j]), round_no, own_id, j)
            body += seal_pair(key, round_no, own_id, j, t, pairs[j])
    return body


def build_share_lists(
    round_no: int, bodies: dict[int, bytes], cohort: Cohort
) -> dict[int, bytes]:
    """Server: sort the entries of the SHARES bodies into one SHARE_LIST per receiver."""
    entries = {}  # (sender, receiver) -> entry
    for sender, body in bodies.items():
        receivers = [j for j in cohort.ids if j != sender]
        parts = split_evenly(body[ROUND_BYTES + ID_BYTES :], SHARE_ENTRY_BYTES)
        entries.update({(sender, j): part for j, part in zip(receivers, parts)})
    return {
        receiver: pack_round(round_no)
        + b"".join(entries[sender, receiver] for sender in cohort.ids if sender != receiver)
        for receiver in cohort.ids
    }


def open_share_list(
    body: bytes,
    round_no: int,
    own_id: int,
    channel_key: dh.DHPrivateKey,
    cpubs: dict[int, bytes],
    t: bytes,
    cohort: Cohort,
) -> dict[int, bytes]:
    """Check and decrypt a SHARE_LIST body. Return the share pair of each other client."""
    cohort.check_id(own_id)
    if len(body) != share_list_bytes(cohort):
        raise ProtocolError("the share list has the wrong length")
    if body[:ROUND_BYTES] != pack_round(round_no):
        raise ProtocolError("the share list is for another round")
    senders = [j for j in cohort.ids if j != own_id]
    pairs = {}
    for j, entry in zip(senders, split_evenly(body[ROUND_BYTES:], SHARE_ENTRY_BYTES)):
        key = derive_channel_key(shared_secret(channel_key, cpubs[j]), round_no, j, own_id)
        pairs[j] = open_pair(key, round_no, j, own_id, t, entry)
        check_share(pairs[j][:SHARE_BYTES])  # both raise if the share is not below q
        check_share(pairs[j][SHARE_BYTES:])
    return pairs


# --- step 4: the self mask


def self_mask(seed: bytes, round_no: int, client_id: int) -> np.ndarray:
    """Expand the seed b_i into the mask that only client i can compute."""
    if len(seed) != SEED_BYTES:
        raise ValueError(f"the seed must have {SEED_BYTES} bytes")
    info = LABEL_SELF + pack_round(round_no) + encode_id(client_id)
    return mask_vector(derive_key(seed, info))


# --- step 5: the survivor list


def pack_flags(survivors, cohort: Cohort) -> bytes:
    """Return one flag byte per client: 1 for a client whose update arrived, else 0."""
    if not set(survivors) <= set(cohort.ids):
        raise ValueError(f"a survivor must be a client 1 to {cohort.n}")
    return bytes(int(j in survivors) for j in cohort.ids)


def survivors_of(flags: bytes) -> tuple[int, ...]:
    """Return the ids whose flag is 1. Position k (from 0) belongs to client k + 1."""
    return tuple(k + 1 for k, flag in enumerate(flags) if flag == 1)


def check_survivors(body: bytes, round_no: int, own_id: int, cohort: Cohort) -> bytes:
    """Check a SURVIVORS body and return the flags. Any failure raises ProtocolError."""
    cohort.check_id(own_id)
    if len(body) != survivors_bytes(cohort):
        raise ProtocolError("the survivor list has the wrong length")
    if body[:ROUND_BYTES] != pack_round(round_no):
        raise ProtocolError("the survivor list is for another round")
    flags = body[ROUND_BYTES:]
    if any(flag not in (0, 1) for flag in flags):
        raise ProtocolError("a survivor flag is neither 0 nor 1")
    survivors = survivors_of(flags)
    if own_id not in survivors:
        raise ProtocolError("the survivor list leaves us out")
    # A sum of fewer updates would hide each of them less than the design promises.
    if len(survivors) < cohort.threshold:
        raise ProtocolError("the survivor list has too few clients")
    return flags


def survivor_signed_bytes(round_no: int, t: bytes, flags: bytes) -> bytes:
    """Return the bytes that a survivor signs. T ties the signature to this run.

    The number of flags is the number of clients, so lists for different numbers of clients
    give signed bytes of different length.
    """
    if len(t) != HASH_BYTES or not MIN_CLIENTS <= len(flags) <= MAX_CLIENTS:
        raise ValueError("T or the flags have the wrong length")
    return LABEL_ALIVE + pack_round(round_no) + t + flags


def sign_survivors(
    round_no: int, t: bytes, flags: bytes, signing_key: rsa.RSAPrivateKey
) -> bytes:
    """Sign the survivor list. The result has 384 bytes."""
    return sign(signing_key, survivor_signed_bytes(round_no, t, flags))


def make_survivor_sig(round_no: int, client_id: int, flags: bytes, signature: bytes) -> bytes:
    """Build the SURVIVOR_SIG body: round, id, flags, signature."""
    return pack_round(round_no) + encode_id(client_id) + flags + signature


# --- step 6: the release of shares


def make_unmask_request(
    round_no: int, flags: bytes, signatures: dict[int, bytes], cohort: Cohort
) -> bytes:
    """Server: build the UNMASK_REQUEST body, with zeros for a client that did not sign."""
    slots = b"".join(signatures.get(j, NO_SIGNATURE) for j in cohort.ids)
    return pack_round(round_no) + flags + slots


def check_unmask_request(
    body: bytes,
    round_no: int,
    own_id: int,
    flags: bytes,
    own_signature: bytes,
    t: bytes,
    roster: Roster,
) -> None:
    """Return only if at least t clients signed the same survivor list that we signed.

    DS-21: a client signs one list per round, and two lists would need 2t signatures, more
    than the n clients have (2t > n for every n, DS-29). So every client that gets past this
    check does so with the same list. The number and t come from our own roster.
    """
    cohort = roster.cohort
    cohort.check_id(own_id)
    if len(body) != unmask_request_bytes(cohort):
        raise ProtocolError("the unmask request has the wrong length")
    if body[:ROUND_BYTES] != pack_round(round_no):
        raise ProtocolError("the unmask request is for another round")
    flags_end = ROUND_BYTES + cohort.n
    if body[ROUND_BYTES:flags_end] != flags:
        raise ProtocolError("the unmask request has another survivor list than we signed")

    signed = survivor_signed_bytes(round_no, t, flags)  # from our own values only
    count = 0
    for j, slot in zip(cohort.ids, split_evenly(body[flags_end:], SIG_BYTES)):
        if j == own_id and slot != own_signature:
            raise ProtocolError("our own survivor signature was changed")
        if slot == NO_SIGNATURE:
            continue
        # An honest client never signs a list that leaves it out, so this slot must be empty.
        if j not in survivors_of(flags):
            raise ProtocolError(f"client {j} is not in the survivor list but its slot is filled")
        if not verify(roster.public_key(j), signed, slot):
            raise ProtocolError(f"the survivor signature of client {j} is invalid")
        count += 1
    if count < cohort.threshold:
        raise ProtocolError("too few clients signed the survivor list")


def release_shares(
    round_no: int, own_id: int, flags: bytes, held: dict[int, bytes], cohort: Cohort
) -> bytes:
    """Build the UNMASK_SHARES body from the share pairs we hold.

    DS-20: one share for each client, never both. The seed share of a survivor lets the server
    remove its self mask; the key share of a missing client removes its pairwise masks. Both
    together would open the update of that client.
    """
    cohort.check_id(own_id)
    if len(flags) != cohort.n:
        raise ValueError(f"{cohort.n} flags are needed")
    body = pack_round(round_no) + encode_id(own_id)
    for j, flag in zip(cohort.ids, flags):
        key_share, seed_share = held[j][:SHARE_BYTES], held[j][SHARE_BYTES:]
        body += seed_share if flag == 1 else key_share
    return body


# --- step 7: the server removes the masks


def rebuild_seed(shares: dict[int, bytes], cohort: Cohort) -> bytes:
    """Rebuild b_i. A number of 2^256 or more cannot be a seed (DS-22)."""
    value = combine(shares, cohort)
    if value >= 1 << (8 * SEED_BYTES):
        raise ProtocolError("a rebuilt seed is out of range")
    return value.to_bytes(SEED_BYTES, "big")


def rebuild_exponent(shares: dict[int, bytes], pub: bytes, cohort: Cohort) -> int:
    """Rebuild x_j and check that it belongs to the public value of client j (DS-22)."""
    x = combine(shares, cohort)
    if pow(G, x, P) != int.from_bytes(pub, "big"):
        raise ProtocolError("a rebuilt mask key does not match its public value")
    return x


def secret_from_exponent(x: int, peer_pub: bytes) -> bytes:
    """Compute a DH secret from a rebuilt exponent, as the 384 bytes of kex.shared_secret."""
    return pow(decode_public_value(peer_pub), x, P).to_bytes(DH_BYTES, "big")


def remove_masks(
    masked_sum: np.ndarray,
    round_no: int,
    flags: bytes,
    released: dict[int, bytes],
    pubs: dict[int, bytes],
    fingerprints: dict[int, bytes | None],
    cohort: Cohort,
) -> np.ndarray:
    """Turn the sum of the masked updates of the survivors into the sum of their updates.

    Every rebuilt value goes into a key derivation with its full width, zeros on the left
    included. Otherwise about one mask in 256 would stay in the sum.

    `released` holds the UNMASK_SHARES body of each client that answered. `fingerprints` gives
    the h that went into the mask keys of each survivor, or None without defence A.
    """
    columns = {
        holder: split_evenly(body[ROUND_BYTES + ID_BYTES :], SHARE_BYTES)
        for holder, body in released.items()
    }
    survivors = survivors_of(flags)
    total = masked_sum.copy()
    for position, j in enumerate(cohort.ids):
        shares = {holder: column[position] for holder, column in columns.items()}
        if j in survivors:
            total -= self_mask(rebuild_seed(shares, cohort), round_no, j)
            continue
        x = rebuild_exponent(shares, pubs[j], cohort)
        for i in survivors:
            secret = secret_from_exponent(x, pubs[i])
            mask = mask_vector(derive_mask_key(secret, round_no, i, j, fingerprints[i]))
            # Client i added this mask if j has the larger id (section 7), so take it off.
            if j > i:
                total -= mask
            else:
                total += mask
    return total
