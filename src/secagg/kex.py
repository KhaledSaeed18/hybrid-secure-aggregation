"""Signed Diffie-Hellman key agreement (specification, section 6, step 1)."""

import hashlib
import warnings

from cryptography.hazmat.primitives.asymmetric import dh, rsa
from cryptography.utils import CryptographyDeprecationWarning

from secagg.cohort import Cohort
from secagg.errors import ProtocolError
from secagg.group15 import G, P
from secagg.identity import Roster, sign, verify
from secagg.params import DH_BYTES, LABEL_KEX, LABEL_KEYS, MAX_CLIENTS, SIG_BYTES
from secagg.wire import ID_BYTES, ROUND_BYTES, pack_id, pack_round, split_evenly

ADVERT_BYTES = ROUND_BYTES + ID_BYTES + DH_BYTES + SIG_BYTES  # 777


def encode_id(client_id: int) -> bytes:
    """Encode the id of a client, 1 to MAX_CLIENTS, as 1 byte (DS-12).

    wire.pack_id also accepts other values, because ABORT carries id 0 for the server.
    Signed data and key derivation only ever name real clients, so the range is strict here.
    It is no membership check: whether a client belongs to a run is the cohort's matter.
    """
    if type(client_id) is not int or not 1 <= client_id <= MAX_CLIENTS:
        raise ValueError(f"client id must be 1 to {MAX_CLIENTS}")
    return pack_id(client_id)


def _dh_numbers() -> dh.DHParameterNumbers:
    """Return the prime and generator of group 15 in the form the library needs."""
    with warnings.catch_warnings():
        # The library warns that finite-field DH is deprecated. The group is chosen on
        # purpose and the library version is pinned (DS-2), so only this warning is silenced.
        warnings.simplefilter("ignore", CryptographyDeprecationWarning)
        return dh.DHParameterNumbers(P, G)


def new_dh_key() -> dh.DHPrivateKey:
    """Create a fresh DH key in group 15.

    A new key in every round makes every mask key new (DS-9).
    """
    return _dh_numbers().parameters().generate_private_key()


def dh_public_bytes(dh_private_key: dh.DHPrivateKey) -> bytes:
    """Return the public value as 384 bytes, big-endian, left-padded with zeros."""
    return dh_private_key.public_key().public_numbers().y.to_bytes(DH_BYTES, "big")


def decode_public_value(pub: bytes) -> int:
    """Return the public value as an integer, after checking 2 <= pub <= p-2.

    The values 0, 1 and p-1 would force a shared secret that anyone can guess.
    """
    if len(pub) != DH_BYTES:
        raise ProtocolError("a DH public value has the wrong length")
    y = int.from_bytes(pub, "big")
    if not 2 <= y <= P - 2:
        raise ProtocolError("a DH public value is out of range")
    return y


def advert_signed_bytes(round_no: int, client_id: int, pub: bytes) -> bytes:
    """Return the bytes that a key advert signs.

    The label separates this signature from fingerprint signatures. The round and the id
    stop it from being reused in another round or for another client.
    """
    if len(pub) != DH_BYTES:
        raise ValueError(f"a DH public value must have {DH_BYTES} bytes")
    return LABEL_KEX + pack_round(round_no) + encode_id(client_id) + pub


def make_advert(
    round_no: int,
    client_id: int,
    dh_private_key: dh.DHPrivateKey,
    signing_key: rsa.RSAPrivateKey,
) -> bytes:
    """Build the KEY_ADVERT body: round, id, DH public value, signature.

    Plain DH does not say who sent a value, so the server could replace it with its own.
    The signature prevents that.
    """
    pub = dh_public_bytes(dh_private_key)
    signature = sign(signing_key, advert_signed_bytes(round_no, client_id, pub))
    return pack_round(round_no) + encode_id(client_id) + pub + signature


def advert_public_value(body: bytes) -> bytes:
    """Return the 384 bytes of the DH public value in a KEY_ADVERT body.

    There is no signature check here. The server uses this to compute T, and it relays
    adverts without verifying them; the clients verify them in check_key_list.
    """
    if len(body) != ADVERT_BYTES:
        raise ProtocolError("a key advert has the wrong length")
    return body[ROUND_BYTES + ID_BYTES : -SIG_BYTES]


def check_key_list(
    body: bytes, round_no: int, own_id: int, own_advert: bytes, roster: Roster
) -> dict[int, bytes]:
    """Check a KEY_LIST body and return the public value of every client by id.

    Position j must hold the advert of client j, so the server cannot repeat, reorder or
    drop entries. The number of entries comes from the client's own roster (DS-28). Any
    failure raises ProtocolError and nothing is returned.
    """
    cohort = roster.cohort
    cohort.check_id(own_id)
    if len(body) != cohort.n * ADVERT_BYTES:
        raise ProtocolError("the key list has the wrong length")

    pubs = {}
    for j, entry in zip(cohort.ids, split_evenly(body, ADVERT_BYTES)):
        entry_round = entry[:ROUND_BYTES]
        entry_id = entry[ROUND_BYTES : ROUND_BYTES + ID_BYTES]
        pub = advert_public_value(entry)
        signature = entry[-SIG_BYTES:]

        if entry_id != encode_id(j):
            raise ProtocolError(f"key list position {j} holds another id")
        if entry_round != pack_round(round_no):
            raise ProtocolError(f"the key advert of client {j} is for another round")
        decode_public_value(pub)
        # The signed bytes are rebuilt from our own round number and the position j, so
        # the signature is checked against what we expect, not against what was claimed.
        signed = advert_signed_bytes(round_no, j, pub)
        if not verify(roster.public_key(j), signed, signature):
            raise ProtocolError(f"the key advert of client {j} has an invalid signature")
        if j == own_id and entry != own_advert:
            raise ProtocolError("our own key advert was changed")
        pubs[j] = pub
    return pubs


def shared_secret(dh_private_key: dh.DHPrivateKey, peer_pub: bytes) -> bytes:
    """Compute the DH shared secret as exactly 384 bytes.

    The range is checked again here, so this function is safe even if a caller forgot to.
    The secret is a group element, not a uniform key: it must go through HKDF before use.
    """
    y = decode_public_value(peer_pub)
    with warnings.catch_warnings():
        # Same deprecation warning and same reason as in _dh_numbers (DS-2).
        warnings.simplefilter("ignore", CryptographyDeprecationWarning)
        peer_key = dh.DHPublicNumbers(y, _dh_numbers()).public_key()
        secret = dh_private_key.exchange(peer_key)
    # The specification fixes the secret at 384 bytes, left-padded, so that every
    # implementation feeds the same bytes to the key derivation.
    if len(secret) != DH_BYTES:
        raise ProtocolError("the DH shared secret has the wrong length")
    return secret


def key_list_hash(round_no: int, pubs: dict[int, bytes], cohort: Cohort) -> bytes:
    """Compute T, the SHA-256 hash of the round number and the public values of all clients.

    Signing T with the fingerprint ties the signature to the fresh keys of this round, so
    it cannot be replayed in another run (section 6). Each client adds an entry of fixed
    length, so two different numbers of clients give inputs of different length: T names
    the number (section 2).
    """
    if set(pubs) != set(cohort.ids):
        raise ValueError(f"the public values of exactly the clients 1 to {cohort.n} are needed")
    data = LABEL_KEYS + pack_round(round_no)
    for j in cohort.ids:
        if len(pubs[j]) != DH_BYTES:
            raise ValueError(f"a DH public value must have {DH_BYTES} bytes")
        data += encode_id(j) + pubs[j]
    return hashlib.sha256(data).digest()
