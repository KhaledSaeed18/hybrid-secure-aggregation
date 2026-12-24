"""Signed fingerprints: defence B (specification, section 6, step 3).

Every client signs the hash h of the round message it received and the hash T of the key
list it received. A client uploads only after it has seen that all five clients signed the
same h and the same T.
"""

from cryptography.hazmat.primitives.asymmetric import rsa

from secagg.errors import ProtocolError
from secagg.identity import Roster, sign, verify
from secagg.kex import encode_id
from secagg.params import HASH_BYTES, LABEL_FP, SIG_BYTES
from secagg.wire import ID_BYTES, ROUND_BYTES, pack_round, split_evenly

FINGERPRINT_BYTES = ROUND_BYTES + ID_BYTES + HASH_BYTES + HASH_BYTES + SIG_BYTES  # 457

# Where each field of an entry ends.
ROUND_END = ROUND_BYTES
ID_END = ROUND_END + ID_BYTES
H_END = ID_END + HASH_BYTES
T_END = H_END + HASH_BYTES


def fingerprint_signed_bytes(round_no: int, client_id: int, h: bytes, t: bytes) -> bytes:
    """Return the bytes that a fingerprint signs.

    The label separates this signature from key advert signatures. The round and T stop it
    from being replayed in another round or another run. The id ties it to one client.
    """
    if len(h) != HASH_BYTES or len(t) != HASH_BYTES:
        raise ValueError(f"h and T must have {HASH_BYTES} bytes each")
    return LABEL_FP + pack_round(round_no) + encode_id(client_id) + h + t


def make_fingerprint(
    round_no: int, client_id: int, h: bytes, t: bytes, signing_key: rsa.RSAPrivateKey
) -> bytes:
    """Build the FINGERPRINT body: round, id, h, T, signature."""
    signature = sign(signing_key, fingerprint_signed_bytes(round_no, client_id, h, t))
    return pack_round(round_no) + encode_id(client_id) + h + t + signature


def check_fingerprint_list(
    body: bytes, round_no: int, own_id: int, own_entry: bytes, h: bytes, t: bytes, roster: Roster
) -> None:
    """Return only if every client of the roster signed our own h and T for this round.

    Any failure in the received list raises ProtocolError. A ValueError means that the
    caller passed a bad round, id, h or T of its own.
    """
    cohort = roster.cohort  # the number from our own roster, never from the server (DS-28)
    cohort.check_id(own_id)
    fingerprint_signed_bytes(round_no, own_id, h, t)  # raises ValueError on a bad argument
    if len(body) != cohort.n * FINGERPRINT_BYTES:
        raise ProtocolError("the fingerprint list has the wrong length")

    for j, entry in zip(cohort.ids, split_evenly(body, FINGERPRINT_BYTES)):
        # Position j must hold the entry of client j. Without this rule the server could
        # send us n copies of our own entry, and every value and signature would match.
        if entry[ROUND_END:ID_END] != encode_id(j):
            raise ProtocolError(f"fingerprint list position {j} holds another id")
        if entry[:ROUND_END] != pack_round(round_no):
            raise ProtocolError(f"the fingerprint of client {j} is for another round")
        if entry[ID_END:H_END] != h:
            raise ProtocolError(f"client {j} received a different round message")
        if entry[H_END:T_END] != t:
            raise ProtocolError(f"client {j} received a different key list")
        # The signed bytes are rebuilt from our own round, h and T and the position j, never
        # from the received fields. So a valid signature proves exactly the statement we
        # need: client j signed the same values that we hold.
        signed = fingerprint_signed_bytes(round_no, j, h, t)
        if not verify(roster.public_key(j), signed, entry[T_END:]):
            raise ProtocolError(f"the fingerprint of client {j} has an invalid signature")
        # We sign once per round, so any other entry under our id is not the one we sent.
        if j == own_id and entry != own_entry:
            raise ProtocolError("our own fingerprint was changed")
