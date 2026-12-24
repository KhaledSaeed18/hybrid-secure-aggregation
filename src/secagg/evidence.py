"""Signed round messages and evidence records (design specification, section 12a).

The server signs every round message. If two clients received different ones in the same
round, the two signatures together show that the server sent both. Anyone who has the
roster and the server's public key can check such a record alone.

DS-16: evidence is never needed for privacy. Defence B alone decides about the upload.
"""

from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric import rsa

from secagg.cohort import Cohort
from secagg.errors import ProtocolError
from secagg.fingerprints import (
    FINGERPRINT_BYTES,
    H_END,
    ID_END,
    ROUND_END,
    T_END,
    fingerprint_signed_bytes,
)
from secagg.identity import Roster, sign, verify
from secagg.kex import encode_id
from secagg.params import (
    EVIDENCE_MAGIC,
    HASH_BYTES,
    LABEL_MODEL,
    MAX_CLIENTS,
    SIG_BYTES,
)
from secagg.roundmsg import roundmsg_bytes
from secagg.wire import ID_BYTES, ROUND_BYTES, pack_round


def signed_roundmsg_bytes(cohort: Cohort) -> int:
    """Return the length of a signed round message: 51 + n + 8 D + 384 (204,040 for five)."""
    return roundmsg_bytes(cohort) + SIG_BYTES

SIGNED_FINGERPRINT_BYTES = FINGERPRINT_BYTES + SIG_BYTES  # 841
STATEMENT_BYTES = ID_BYTES + HASH_BYTES + SIG_BYTES + SIG_BYTES  # 801
RECORD_HEADER_BYTES = len(EVIDENCE_MAGIC) + ROUND_BYTES + HASH_BYTES  # magic, r, T: 52
# The same for every number of clients, because a record always names two of them.
EVIDENCE_BYTES = RECORD_HEADER_BYTES + 2 * STATEMENT_BYTES  # 1,654


# --- the server's signature


def model_signed_bytes(round_no: int, t: bytes, h: bytes) -> bytes:
    """Return the bytes that the server signs for one round message.

    The label separates this signature from those of the clients. T holds the fresh DH
    values of all clients, so the signature belongs to one run of one round.
    """
    if len(t) != HASH_BYTES or len(h) != HASH_BYTES:
        raise ValueError(f"T and h must have {HASH_BYTES} bytes each")
    return LABEL_MODEL + pack_round(round_no) + t + h


def sign_model(round_no: int, t: bytes, h: bytes, server_signing_key: rsa.RSAPrivateKey) -> bytes:
    """Sign the fingerprint h of a round message. The result has 384 bytes."""
    return sign(server_signing_key, model_signed_bytes(round_no, t, h))


def verify_model(
    round_no: int, t: bytes, h: bytes, signature: bytes, server_public_key: rsa.RSAPublicKey
) -> bool:
    """Return True only if the server signed exactly this round, T and h."""
    try:
        return verify(server_public_key, model_signed_bytes(round_no, t, h), signature)
    except (ValueError, TypeError):  # a field of a wrong length, range or type
        return False


# --- the record


@dataclass(frozen=True)
class Statement:
    """What one client received: its own signature and the server's signature on the same h."""

    client_id: int
    h: bytes
    client_signature: bytes  # from its FINGERPRINT (section 6, step 3)
    server_signature: bytes  # on r, T and h

    def encode(self) -> bytes:
        """Return the 801 bytes of one statement."""
        return encode_id(self.client_id) + self.h + self.client_signature + self.server_signature


@dataclass(frozen=True)
class Evidence:
    """Two statements about different round messages in one round with one key list."""

    round_no: int
    t: bytes
    first: Statement
    second: Statement

    def encode(self) -> bytes:
        """Return the 1,654 bytes of section 12a."""
        data = (
            EVIDENCE_MAGIC
            + pack_round(self.round_no)
            + self.t
            + self.first.encode()
            + self.second.encode()
        )
        if len(data) != EVIDENCE_BYTES:
            raise ValueError("a field of the evidence has the wrong length")
        return data


def _parse_statement(data: bytes) -> Statement:
    """Split the 801 bytes of one statement."""
    client_id = data[0]
    # Only the format: whether the client is in the roster is checked by verify_evidence.
    if not 1 <= client_id <= MAX_CLIENTS:
        raise ProtocolError("the evidence names an unknown client")
    h_end = ID_BYTES + HASH_BYTES
    return Statement(
        client_id=client_id,
        h=data[ID_BYTES:h_end],
        client_signature=data[h_end:-SIG_BYTES],
        server_signature=data[-SIG_BYTES:],
    )


def parse_evidence(data: bytes) -> Evidence:
    """Read a record. This checks only the format; verify_evidence checks what it proves."""
    if len(data) != EVIDENCE_BYTES:
        raise ProtocolError("the evidence record has the wrong length")
    if not data.startswith(EVIDENCE_MAGIC):
        raise ProtocolError("not an evidence record")
    round_end = len(EVIDENCE_MAGIC) + ROUND_BYTES
    first_end = RECORD_HEADER_BYTES + STATEMENT_BYTES
    return Evidence(
        round_no=int.from_bytes(data[len(EVIDENCE_MAGIC):round_end], "big"),
        t=data[round_end:RECORD_HEADER_BYTES],
        first=_parse_statement(data[RECORD_HEADER_BYTES:first_end]),
        second=_parse_statement(data[first_end:]),
    )


def verify_evidence(
    evidence: Evidence, server_public_key: rsa.RSAPublicKey, roster: Roster
) -> bool:
    """Return True only if the record proves that the server sent two different messages.

    DS-17: all four signatures are needed. Without the clients' signatures, a replayed key
    list could make a restarted honest server sign twice for the same round and T.
    """
    first, second = evidence.first, evidence.second
    # A record is checked with the roster of the run that made it (section 12a).
    if not (roster.cohort.has(first.client_id) and roster.cohort.has(second.client_id)):
        return False
    # One client, or one fingerprint twice, shows nothing about the server.
    if first.client_id == second.client_id or first.h == second.h:
        return False
    return all(
        _verify_statement(statement, evidence.round_no, evidence.t, server_public_key, roster)
        for statement in (first, second)
    )


def _verify_statement(
    statement: Statement,
    round_no: int,
    t: bytes,
    server_public_key: rsa.RSAPublicKey,
    roster: Roster,
) -> bool:
    """Check both signatures of a statement over bytes built here from r, T and h."""
    try:
        signed = fingerprint_signed_bytes(round_no, statement.client_id, statement.h, t)
        client_key = roster.public_key(statement.client_id)
        client_signed = verify(client_key, signed, statement.client_signature)
    except (ValueError, TypeError, KeyError):  # a field of a wrong length, range or type
        return False
    return client_signed and verify_model(
        round_no, t, statement.h, statement.server_signature, server_public_key
    )


def find_evidence(
    round_no: int,
    own_id: int,
    entries: list[tuple[bytes, bytes]],
    server_public_key: rsa.RSAPublicKey,
    roster: Roster,
) -> Evidence | None:
    """Look for a client that signed another fingerprint than we did.

    `entries` holds a pair (FINGERPRINT body, server signature) for each client, in the
    order of the ids, as many as the roster names. The pair at our own position is our own
    statement. DS-15: only public data is used here.
    """
    cohort = roster.cohort
    cohort.check_id(own_id)
    if len(entries) != cohort.n or any(
        len(body) != FINGERPRINT_BYTES or len(signature) != SIG_BYTES
        for body, signature in entries
    ):
        raise ValueError(f"{cohort.n} pairs of a fingerprint and a server signature are needed")

    own_body = entries[own_id - 1][0]
    t = own_body[H_END:T_END]
    own_statement = _statement_of(own_id, entries[own_id - 1])
    for j, entry in zip(cohort.ids, entries):
        body = entry[0]
        if j == own_id:
            continue
        if body[:ROUND_END] != pack_round(round_no) or body[ROUND_END:ID_END] != encode_id(j):
            continue
        # With another T the two clients are not in the same run of the round.
        if body[H_END:T_END] != t:
            continue
        evidence = Evidence(round_no, t, own_statement, _statement_of(j, entry))
        if verify_evidence(evidence, server_public_key, roster):
            return evidence
    return None


def _statement_of(client_id: int, entry: tuple[bytes, bytes]) -> Statement:
    """Take h and the client's signature out of a fingerprint body."""
    body, server_signature = entry
    return Statement(client_id, body[ID_END:H_END], body[T_END:], server_signature)
