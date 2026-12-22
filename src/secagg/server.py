"""The honest server as a state machine (design specification, section 6).

It takes one message and returns the messages to send, so it does not know about
sockets (DS-11). It relays adverts and fingerprints without verifying signatures:
the clients verify them, because the server is the adversary of the threat model
(section 1) and its own checks would protect nobody. Its checks here only keep a
broken message from entering the round.
"""

import enum

import numpy as np
from cryptography.hazmat.primitives.asymmetric import rsa

from secagg.encoding import add_mod, decode_sum
from secagg.evidence import SIGNED_FINGERPRINT_BYTES, sign_model
from secagg.fingerprints import FINGERPRINT_BYTES
from secagg.kex import (
    ADVERT_BYTES,
    ID_BYTES,
    ROUND_BYTES,
    advert_public_value,
    key_list_hash,
)
from secagg.masks import ELEMENT_BYTES
from secagg.model import unflatten
from secagg.params import CLIENT_IDS, D, N_CLIENTS, SERVER_ID
from secagg.roundmsg import RoundMessage, encode, fingerprint
from secagg.wire import MsgType, bytes_to_vector, pack_id, pack_round, vector_to_bytes

PerClient = dict[int, list[tuple[MsgType, bytes]]]  # messages to send, by client id

PREFIX_BYTES = ROUND_BYTES + ID_BYTES  # every client message begins with r and id


class ServerState(enum.Enum):
    """What the server is waiting for."""

    IDLE = "idle"
    WAIT_ADVERTS = "wait for key adverts"
    WAIT_FINGERPRINTS = "wait for fingerprints"
    WAIT_UPDATES = "wait for masked updates"


# The one legal message type in each waiting state, and its fixed body length.
EXPECTED = {
    ServerState.WAIT_ADVERTS: (MsgType.KEY_ADVERT, ADVERT_BYTES),
    ServerState.WAIT_FINGERPRINTS: (MsgType.FINGERPRINT, FINGERPRINT_BYTES),
    ServerState.WAIT_UPDATES: (MsgType.MASKED_UPDATE, PREFIX_BYTES + ELEMENT_BYTES * D),
}


class Server:
    """Runs rounds with five clients and adds up their masked updates."""

    def __init__(self, weights, learning_rate, *, expect_fingerprints=True, signing_key=None):
        """Take the starting model (W1, b1, W2, b2) and the learning rate.

        expect_fingerprints is the server's own setting for defence B. The server
        never tells the clients their switches (DS-1). With signing_key, an RSA private key,
        the server signs every round message (section 12a).
        """
        self.weights = tuple(array.copy() for array in weights)
        self.learning_rate = learning_rate
        # Encode once now: weights of a wrong shape or type must fail here with a
        # ValueError and not later inside handle, which never raises.
        encode(RoundMessage(0, learning_rate, *self.weights))
        # Checked now for the same reason.
        if signing_key is not None and not isinstance(signing_key, rsa.RSAPrivateKey):
            raise ValueError("the signing key must be an RSA private key")
        self._expect_fingerprints = expect_fingerprints
        self._signing_key = signing_key
        self.state = ServerState.IDLE
        self.round_no = None
        self.raw_sum = None
        self.aborted = False
        self.abort_reason = None
        self.received_updates = {}
        self._bodies = {}  # client id -> body received in the current step

    def start_round(self, round_no: int) -> PerClient:
        """Begin a round: send ROUND_START to all five clients."""
        if self.state is not ServerState.IDLE:
            raise ValueError("a round is already running")
        body = pack_round(round_no)  # ValueError if the number is out of range
        self.round_no = round_no
        self.raw_sum = None
        self.aborted = False
        self.abort_reason = None
        self.received_updates = {}
        self._bodies = {}
        self.state = ServerState.WAIT_ADVERTS
        return self._to_all(MsgType.ROUND_START, body)

    def round_message_for(self, client_id: int) -> bytes:
        """Return the round message for one client. An honest server ignores the id."""
        return encode(RoundMessage(self.round_no, self.learning_rate, *self.weights))

    def handle(self, client_id: int, msg_type: MsgType, body: bytes) -> PerClient:
        """Process one message from a client and return the messages to send.

        It never raises: a bad message aborts the round.
        """
        if self.state is ServerState.IDLE or client_id not in CLIENT_IDS:
            return {}
        # A late frame of an earlier round, ABORT included, must not disturb this round. A
        # greater round number or a body without a full one fails a check below.
        if len(body) >= ROUND_BYTES:
            if int.from_bytes(body[:ROUND_BYTES], "big") < self.round_no:
                return {}
        if msg_type == MsgType.ABORT:
            return self._abort(f"client {client_id} aborted")

        expected_type, expected_length = EXPECTED[self.state]
        if self._signing_key is not None and self.state is ServerState.WAIT_FINGERPRINTS:
            # Each client passes on the signature it received from us (section 12a).
            expected_length = SIGNED_FINGERPRINT_BYTES
        if msg_type != expected_type:
            return self._abort(f"unexpected message type from client {client_id}")
        if len(body) != expected_length:
            return self._abort(f"wrong message length from client {client_id}")
        if body[:PREFIX_BYTES] != pack_round(self.round_no) + pack_id(client_id):
            return self._abort(f"wrong round or id from client {client_id}")
        if client_id in self._bodies:
            return self._abort(f"second message of one step from client {client_id}")

        self._bodies[client_id] = body
        if self.state is ServerState.WAIT_UPDATES:
            self.received_updates[client_id] = bytes_to_vector(body[PREFIX_BYTES:], D)
        if len(self._bodies) < N_CLIENTS:
            return {}
        return self._finish_step()

    def on_timeout(self) -> PerClient:
        """Abort a running round. Dropouts are not handled (section 2, timeout)."""
        if self.state is ServerState.IDLE:
            return {}
        return self._abort("timeout")

    def decoded_sum(self) -> np.ndarray:
        """Return the sum of the last completed round as float64 values."""
        if self.raw_sum is None:
            raise ValueError("there is no sum")
        return decode_sum(self.raw_sum)

    def apply_result(self) -> None:
        """Add the average of the five updates to the weights."""
        step = unflatten(self.decoded_sum() / N_CLIENTS)
        # An update is already -learning_rate * gradient (section 8), so it is added.
        self.weights = tuple(old + change for old, change in zip(self.weights, step))

    def _finish_step(self) -> PerClient:
        """All five messages of a step are here: answer them and move on."""
        # The lists carry the entries in the order of the ids, not of arrival (section 4).
        bodies = self._bodies
        in_order = b"".join(bodies[client_id] for client_id in CLIENT_IDS)
        self._bodies = {}

        if self.state is ServerState.WAIT_ADVERTS:
            round_messages = self._round_message_bodies(bodies)
            if self._expect_fingerprints:
                self.state = ServerState.WAIT_FINGERPRINTS
            else:
                self.state = ServerState.WAIT_UPDATES
            return {
                client_id: [
                    (MsgType.KEY_LIST, in_order),
                    (MsgType.ROUND_MSG, round_messages[client_id]),
                ]
                for client_id in CLIENT_IDS
            }

        if self.state is ServerState.WAIT_FINGERPRINTS:
            self.state = ServerState.WAIT_UPDATES
            return self._to_all(MsgType.FINGERPRINT_LIST, in_order)

        # WAIT_UPDATES: in the sum the masks of every pair cancel (section 7).
        self.raw_sum = add_mod(list(self.received_updates.values()))
        self.state = ServerState.IDLE
        body = pack_round(self.round_no) + vector_to_bytes(self.raw_sum)
        return self._to_all(MsgType.RESULT, body)

    def _round_message_bodies(self, adverts: dict[int, bytes]) -> dict[int, bytes]:
        """Return the ROUND_MSG body for each client, signed if the server has a key.

        The signature covers T, so it belongs to the fresh DH keys of this run (section 12a).
        """
        messages = {client_id: self.round_message_for(client_id) for client_id in CLIENT_IDS}
        if self._signing_key is None:
            return messages
        pubs = {client_id: advert_public_value(adverts[client_id]) for client_id in CLIENT_IDS}
        t = key_list_hash(self.round_no, pubs)
        return {
            client_id: message
            + sign_model(self.round_no, t, fingerprint(message), self._signing_key)
            for client_id, message in messages.items()
        }

    def _abort(self, reason: str) -> PerClient:
        """Stop the round and tell all five clients. The reason stays local (section 4)."""
        self.aborted = True
        self.abort_reason = reason
        self.raw_sum = None
        self._bodies = {}
        self.state = ServerState.IDLE
        return self._to_all(MsgType.ABORT, pack_round(self.round_no) + pack_id(SERVER_ID))

    def _to_all(self, msg_type: MsgType, body: bytes) -> PerClient:
        """Address the same message to every client."""
        return {client_id: [(msg_type, body)] for client_id in CLIENT_IDS}
