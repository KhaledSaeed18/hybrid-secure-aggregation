"""The client state machine (specification, section 6).

The server is the adversary, so every byte that reaches Client.handle is hostile until it
has been checked. The class takes one message and returns the messages to send. It knows
nothing about sockets (DS-11).
"""

import enum

import numpy as np
from cryptography.hazmat.primitives.asymmetric import rsa

from secagg.encoding import decode_sum, encode_update
from secagg.errors import ProtocolError
from secagg.fingerprints import check_fingerprint_list, make_fingerprint
from secagg.identity import Roster, public_key_to_der
from secagg.kex import (
    ROUND_BYTES,
    check_key_list,
    key_list_hash,
    make_advert,
    new_dh_key,
    shared_secret,
)
from secagg.masks import apply_masks, derive_mask_key, mask_vector
from secagg.model import compute_update
from secagg.params import CLIENT_IDS, D, N_IN, N_OUT
from secagg.roundmsg import fingerprint, parse
from secagg.wire import MsgType, bytes_to_vector, pack_id, pack_round, vector_to_bytes

Outgoing = list[tuple[MsgType, bytes]]  # messages a client sends to the server


class ClientState(enum.Enum):
    """What the client is waiting for (DS-13)."""

    IDLE = "idle"
    WAIT_KEY_LIST = "wait for the key list"
    WAIT_ROUND_MSG = "wait for the round message"
    WAIT_FP_LIST = "wait for the fingerprint list"
    WAIT_RESULT = "wait for the result"


# DS-13: during a round, exactly one message type is legal in each state.
LEGAL_MESSAGE = {
    ClientState.WAIT_KEY_LIST: MsgType.KEY_LIST,
    ClientState.WAIT_ROUND_MSG: MsgType.ROUND_MSG,
    ClientState.WAIT_FP_LIST: MsgType.FINGERPRINT_LIST,
    ClientState.WAIT_RESULT: MsgType.RESULT,
}


def _check_sample(sample) -> None:
    """Raise ValueError unless the sample is (784 float64 values in [0, 1], label 0..9)."""
    if not isinstance(sample, tuple) or len(sample) != 2:
        raise ValueError("the sample must be a pair (x, label)")
    x, label = sample
    if not isinstance(x, np.ndarray) or x.dtype != np.float64 or x.shape != (N_IN,):
        raise ValueError(f"the input must be a float64 array of shape ({N_IN},)")
    # DS-15 relies on this range. A NaN fails every comparison, so it is refused as well.
    if not ((x >= 0.0) & (x <= 1.0)).all():
        raise ValueError("every value of the input must be in [0, 1]")
    # In Python True == 1, so bool is refused by name.
    if isinstance(label, bool) or not isinstance(label, (int, np.integer)):
        raise ValueError("the label must be an integer")
    if not 0 <= label < N_OUT:
        raise ValueError(f"the label must be 0 to {N_OUT - 1}")


class Client:
    """One client. It lives for many rounds, but keeps no round secret between them."""

    def __init__(
        self,
        client_id: int,
        signing_key: rsa.RSAPrivateKey,
        roster: Roster,
        sample: tuple[np.ndarray, int],
        *,
        defence_a: bool = True,
        defence_b: bool = True,
    ):
        """Check the local configuration. Raises ValueError if any part of it is wrong."""
        if client_id not in CLIENT_IDS:
            raise ValueError("client id must be 1 to 5")
        # With a wrong key, the other clients would reject everything this client signs.
        own_public = public_key_to_der(signing_key.public_key())
        if own_public != public_key_to_der(roster.public_key(client_id)):
            raise ValueError("the signing key does not match the roster entry")
        _check_sample(sample)

        self.client_id = client_id
        # DS-1: the switches are set here and nowhere else, so no message can change them.
        self.defence_a = defence_a
        self.defence_b = defence_b
        self._signing_key = signing_key
        self._roster = roster  # DS-5: from our own disk, never from the network
        self._x = sample[0].copy()  # a copy, so the caller cannot change it later
        self._label = int(sample[1])

        self.state = ClientState.IDLE
        self.last_round = -1  # so that round 0 is acceptable
        self.result = None
        self.completed_rounds = 0
        self.uploaded = False
        self.abort_reason = None
        self.encoded_update = None  # test-only hook (section 8); never sent
        self._erase_round()

    # --- the two entry points

    def handle(self, msg_type: MsgType, body: bytes) -> Outgoing:
        """Process one message from the server and return the messages to send.

        This is the only place where a failed check becomes an abort. The checks raise
        ProtocolError; ValueError is included because functions that receive hostile bytes
        may raise it. Any other exception is a programming error and must stay visible.
        """
        try:
            if self.state is ClientState.IDLE:
                return self._on_idle(msg_type, body)
            return self._on_running(msg_type, body)
        except (ProtocolError, ValueError) as error:
            return self._abort(str(error))

    def on_timeout(self) -> Outgoing:
        """The expected message did not arrive in time. A missing message ends the round."""
        if self.state is ClientState.IDLE:
            return []
        return self._abort("timeout")

    # --- one method for each state

    def _on_idle(self, msg_type: MsgType, body: bytes) -> Outgoing:
        """IDLE: only a well-formed ROUND_START counts. Everything else is ignored.

        There is no round to abort here, and late messages of an old round are harmless.
        """
        if msg_type != MsgType.ROUND_START or len(body) != ROUND_BYTES:
            return []
        round_no = int.from_bytes(body, "big")
        # DS-8: a round number is used once, even if its round was aborted. This keeps
        # signatures and mask keys of one round from having a meaning in another one.
        if round_no <= self.last_round:
            self.abort_reason = "the round number is not greater than the last one"
            return [(MsgType.ABORT, body + pack_id(self.client_id))]
        return self._start_round(round_no)

    def _on_running(self, msg_type: MsgType, body: bytes) -> Outgoing:
        """During a round: accept the one legal message of the state, or abort (DS-13).

        A second ROUND_MSG is refused here too. Otherwise the server could show us one
        message for the fingerprint and another one for the training.
        """
        if msg_type == MsgType.ABORT:
            self._abort("the server aborted the round")
            return []  # the server already knows, so there is no reply
        if msg_type != LEGAL_MESSAGE[self.state]:
            raise ProtocolError(f"message {msg_type!r} is not legal in {self.state.name}")

        if self.state is ClientState.WAIT_KEY_LIST:
            return self._on_key_list(body)
        if self.state is ClientState.WAIT_ROUND_MSG:
            return self._on_round_msg(body)
        if self.state is ClientState.WAIT_FP_LIST:
            return self._on_fingerprint_list(body)
        return self._on_result(body)

    def _start_round(self, round_no: int) -> Outgoing:
        """Step 1, first half: make a new DH key and send it signed."""
        # The counter moves now, so an abort later does not make the number usable again.
        self.last_round = round_no
        self.uploaded = False
        self.encoded_update = None
        self._dh_key = new_dh_key()  # new in every round, so every mask key is new (DS-9)
        self._own_advert = make_advert(
            round_no, self.client_id, self._dh_key, self._signing_key
        )
        self.state = ClientState.WAIT_KEY_LIST
        return [(MsgType.KEY_ADVERT, self._own_advert)]

    def _on_key_list(self, body: bytes) -> Outgoing:
        """Step 1, second half: check all five signed public values and compute T."""
        self._pubs = check_key_list(
            body, self.last_round, self.client_id, self._own_advert, self._roster
        )
        self._t = key_list_hash(self.last_round, self._pubs)
        self.state = ClientState.WAIT_ROUND_MSG
        return []

    def _on_round_msg(self, body: bytes) -> Outgoing:
        """Step 2: hash and parse the round message.

        DS-6: both calls get the same received bytes and nothing is encoded again. So h
        stands for exactly the message that we train on.
        """
        self._h = fingerprint(body)
        self._round_msg = parse(body, self.last_round)
        if not self.defence_b:
            return self._upload()
        # Step 3, first half: tell the other clients, signed, what we received.
        self._own_fingerprint = make_fingerprint(
            self.last_round, self.client_id, self._h, self._t, self._signing_key
        )
        self.state = ClientState.WAIT_FP_LIST
        return [(MsgType.FINGERPRINT, self._own_fingerprint)]

    def _on_fingerprint_list(self, body: bytes) -> Outgoing:
        """Step 3, second half: upload only if all five clients signed our h and our T.

        The check raises on any difference, so the upload cannot be reached without it.
        After an upload it would be too late to notice an attack.
        """
        check_fingerprint_list(
            body,
            self.last_round,
            self.client_id,
            self._own_fingerprint,
            self._h,
            self._t,
            self._roster,
        )
        return self._upload()

    def _on_result(self, body: bytes) -> Outgoing:
        """Step 5: decode the sum. Its value cannot be checked (section 1, not goals)."""
        if body[:ROUND_BYTES] != pack_round(self.last_round):
            raise ProtocolError("the result is for another round")
        self.result = decode_sum(bytes_to_vector(body[ROUND_BYTES:], D))
        self.completed_rounds += 1
        self._erase_round()
        self.state = ClientState.IDLE
        return []

    # --- training, masking and the end of a round

    def _upload(self) -> Outgoing:
        """Step 4: train, encode, mask and send."""
        msg = self._round_msg
        u = compute_update(
            msg.W1, msg.b1, msg.W2, msg.b2, msg.learning_rate, self._x, self._label
        )
        # Raises if the update is not finite. This is a second guard: the limit on the
        # weights and the range of the sample make it unreachable (DS-15).
        q = encode_update(u)
        y = apply_masks(q, self.client_id, self._make_masks())

        self.encoded_update = q
        self.uploaded = True
        self.state = ClientState.WAIT_RESULT
        body = pack_round(self.last_round) + pack_id(self.client_id) + vector_to_bytes(y)
        return [(MsgType.MASKED_UPDATE, body)]

    def _make_masks(self) -> dict[int, np.ndarray]:
        """Derive the mask shared with each of the four other clients (section 7).

        The DH secrets and mask keys are local variables on purpose: they are never stored
        in the object, so nothing keeps them after this method returns.
        """
        # Defence A: with h in the key derivation, masks cancel only between clients that
        # received the same round message.
        bound_h = self._h if self.defence_a else None
        masks = {}
        for j in CLIENT_IDS:
            if j == self.client_id:
                continue
            secret = shared_secret(self._dh_key, self._pubs[j])
            key = derive_mask_key(secret, self.last_round, self.client_id, j, bound_h)
            masks[j] = mask_vector(key)
        return masks

    def _abort(self, reason: str) -> Outgoing:
        """End the round without a result. The reason stays local; the server gets no detail."""
        self._erase_round()
        self.abort_reason = reason
        self.state = ClientState.IDLE
        return [(MsgType.ABORT, pack_round(self.last_round) + pack_id(self.client_id))]

    def _erase_round(self) -> None:
        """Forget everything that belongs to one round.

        Without the DH private key, nobody who reads this object later can recompute the
        masks of a finished round. Python cannot overwrite the memory itself; dropping the
        references is what the language allows. The encoded update is kept until the next
        round starts, because it is the documented test-only hook (section 8).
        """
        self._dh_key = None
        self._own_advert = None
        self._pubs = None
        self._t = None
        self._h = None
        self._round_msg = None
        self._own_fingerprint = None
