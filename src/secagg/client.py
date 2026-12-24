"""The client state machine (specification, section 6).

The server is the adversary, so every byte that reaches Client.handle is hostile until it
has been checked. The class takes one message and returns the messages to send. It knows
nothing about sockets (DS-11).
"""

import enum
import os

import numpy as np
from cryptography.hazmat.primitives.asymmetric import rsa

from secagg.encoding import decode_sum, encode_update
from secagg.errors import ProtocolError
from secagg.evidence import (
    SIGNED_FINGERPRINT_BYTES,
    find_evidence,
    signed_roundmsg_bytes,
    verify_model,
)
from secagg.fingerprints import FINGERPRINT_BYTES, check_fingerprint_list, make_fingerprint
from secagg.identity import Roster, public_key_to_der
from secagg.kex import check_key_list, key_list_hash, make_advert, new_dh_key, shared_secret
from secagg.masks import apply_masks, derive_mask_key, mask_vector
from secagg.model import compute_update
from secagg.params import D, N_IN, N_OUT, SEED_BYTES
from secagg.recovery import (
    check_key_list2,
    check_survivors,
    check_unmask_request,
    key_list_hash2,
    make_advert2,
    make_survivor_sig,
    open_share_list,
    release_shares,
    seal_shares,
    self_mask,
    share_secrets,
    sign_survivors,
    survivors_of,
)
from secagg.roundmsg import fingerprint, parse, roundmsg_bytes
from secagg.wire import (
    ROUND_BYTES,
    MsgType,
    bytes_to_vector,
    pack_id,
    pack_round,
    split_evenly,
    vector_to_bytes,
)

Outgoing = list[tuple[MsgType, bytes]]  # messages a client sends to the server


class ClientState(enum.Enum):
    """What the client is waiting for (DS-13)."""

    IDLE = "idle"
    WAIT_KEY_LIST = "wait for the key list"
    WAIT_ROUND_MSG = "wait for the round message"
    WAIT_FP_LIST = "wait for the fingerprint list"
    WAIT_RESULT = "wait for the result"
    # Only with dropout recovery (section 12b).
    WAIT_SHARE_LIST = "wait for the share list"
    WAIT_SURVIVORS = "wait for the survivor list"
    WAIT_UNMASK_REQUEST = "wait for the unmask request"


# DS-13: during a round, exactly one message type is legal in each state.
LEGAL_MESSAGE = {
    ClientState.WAIT_KEY_LIST: MsgType.KEY_LIST,
    ClientState.WAIT_ROUND_MSG: MsgType.ROUND_MSG,
    ClientState.WAIT_FP_LIST: MsgType.FINGERPRINT_LIST,
    ClientState.WAIT_RESULT: MsgType.RESULT,
    ClientState.WAIT_SHARE_LIST: MsgType.SHARE_LIST,
    ClientState.WAIT_SURVIVORS: MsgType.SURVIVORS,
    ClientState.WAIT_UNMASK_REQUEST: MsgType.UNMASK_REQUEST,
}

# With recovery on, the server may be waiting for a silent client in these states.
PATIENT_STATES = (
    ClientState.WAIT_SURVIVORS,
    ClientState.WAIT_UNMASK_REQUEST,
    ClientState.WAIT_RESULT,
)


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
        server_key: rsa.RSAPublicKey | None = None,
        recovery: bool = False,
    ):
        """Check the local configuration. Raises ValueError if any part of it is wrong.

        With server_key, the client accepts only round messages signed by the server and
        keeps evidence of different ones (section 12a). With recovery, a round can finish
        without up to n - t clients that disappear (section 12b).

        DS-28: the number of clients comes from the roster and from nothing else, so there is
        no parameter for it.
        """
        cohort = roster.cohort
        cohort.check_id(client_id)
        if recovery:
            cohort.check_recovery()  # DS-29: with three clients nobody may be missing
        # With a wrong key, the other clients would reject everything this client signs.
        own_public = public_key_to_der(signing_key.public_key())
        if own_public != public_key_to_der(roster.public_key(client_id)):
            raise ValueError("the signing key does not match the roster entry")
        _check_sample(sample)
        if server_key is not None and not isinstance(server_key, rsa.RSAPublicKey):
            raise ValueError("the server key must be an RSA public key")

        self.client_id = client_id
        # DS-1: the switches are set here and nowhere else, so no message can change them.
        self.defence_a = defence_a
        self.defence_b = defence_b
        self.recovery = recovery
        self._server_key = server_key  # DS-1 and DS-5: also only from here
        self._signing_key = signing_key
        self._roster = roster  # DS-5: from our own disk, never from the network
        self.cohort = cohort  # DS-28: from the roster, never from the network
        self._x = sample[0].copy()  # a copy, so the caller cannot change it later
        self._label = int(sample[1])

        self.state = ClientState.IDLE
        self.last_round = -1  # so that round 0 is acceptable
        self.result = None
        self.average = None
        self.survivors = None  # whose updates are in the sum; public, so kept after a round
        self.completed_rounds = 0
        self.uploaded = False
        self.abort_reason = None
        self.encoded_update = None  # test-only hook (section 8); never sent
        self.evidence = None  # public data, so it is kept after an abort (section 12a)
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

    @property
    def waits_longer(self) -> bool:
        """Whether the longer time limit of section 12b holds for the next message."""
        return self.recovery and self.state in PATIENT_STATES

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
        method = {
            MsgType.KEY_LIST: self._on_key_list,
            MsgType.SHARE_LIST: self._on_share_list,
            MsgType.ROUND_MSG: self._on_round_msg,
            MsgType.FINGERPRINT_LIST: self._on_fingerprint_list,
            MsgType.SURVIVORS: self._on_survivors,
            MsgType.UNMASK_REQUEST: self._on_unmask_request,
            MsgType.RESULT: self._on_result,
        }[msg_type]
        return method(body)

    def _start_round(self, round_no: int) -> Outgoing:
        """Step 1, first half: make a new DH key and send it signed."""
        # The counter moves now, so an abort later does not make the number usable again.
        self.last_round = round_no
        self.uploaded = False
        self.encoded_update = None
        self.evidence = None
        self.survivors = None
        self._dh_key = new_dh_key()  # new in every round, so every mask key is new (DS-9)
        if self.recovery:
            # DS-18: a second key for the shares, because the server may rebuild the first.
            self._channel_key = new_dh_key()
            self._own_advert = make_advert2(
                round_no, self.client_id, self._dh_key, self._channel_key, self._signing_key
            )
        else:
            self._own_advert = make_advert(
                round_no, self.client_id, self._dh_key, self._signing_key
            )
        self.state = ClientState.WAIT_KEY_LIST
        return [(MsgType.KEY_ADVERT, self._own_advert)]

    def _on_key_list(self, body: bytes) -> Outgoing:
        """Step 1, second half: check every signed public value and compute T."""
        if self.recovery:
            return self._send_shares(body)
        self._pubs = check_key_list(
            body, self.last_round, self.client_id, self._own_advert, self._roster
        )
        self._t = key_list_hash(self.last_round, self._pubs, self.cohort)
        self.state = ClientState.WAIT_ROUND_MSG
        return []

    def _send_shares(self, body: bytes) -> Outgoing:
        """Step 1b, first half: check the key list and share our two secrets, encrypted."""
        self._pubs, self._cpubs = check_key_list2(
            body, self.last_round, self.client_id, self._own_advert, self._roster
        )
        self._t = key_list_hash2(self.last_round, self._pubs, self._cpubs, self.cohort)
        self._seed = os.urandom(SEED_BYTES)
        pairs = share_secrets(self._dh_key, self._seed, self.cohort)
        self._held = {self.client_id: pairs[self.client_id]}
        shares = seal_shares(
            self.last_round, self.client_id, pairs, self._channel_key, self._cpubs, self._t,
            self.cohort,
        )
        self.state = ClientState.WAIT_SHARE_LIST
        return [(MsgType.SHARES, shares)]

    def _on_share_list(self, body: bytes) -> Outgoing:
        """Step 1b, second half: open the shares of the other clients.

        DS-24: this comes before the fingerprint and the upload. A valid tag shows that the
        sender has our T, so all clients agree on the keys from here on.
        """
        self._held |= open_share_list(
            body, self.last_round, self.client_id, self._channel_key, self._cpubs, self._t,
            self.cohort,
        )
        self._channel_key = None  # it has no further use
        self.state = ClientState.WAIT_ROUND_MSG
        return []

    def _on_round_msg(self, body: bytes) -> Outgoing:
        """Step 2: hash and parse the round message.

        DS-6: both calls get the same received bytes and nothing is encoded again. So h
        stands for exactly the message that we train on.
        """
        if self._server_key is not None:
            if len(body) != signed_roundmsg_bytes(self.cohort):
                raise ProtocolError("the signed round message has the wrong length")
            # From here on, body is the round message alone, as without the extension.
            end = roundmsg_bytes(self.cohort)
            body, self._server_signature = body[:end], body[end:]
        self._h = fingerprint(body)
        self._round_msg = parse(body, self.last_round, self.cohort)
        # Section 12a: the server must have signed our own h and T, not values it names.
        if self._server_key is not None and not verify_model(
            self.last_round, self._t, self._h, self._server_signature, self._server_key
        ):
            raise ProtocolError("the round message has an invalid server signature")
        if not self.defence_b:
            return self._upload()
        # Step 3, first half: tell the other clients, signed, what we received.
        self._own_fingerprint = make_fingerprint(
            self.last_round, self.client_id, self._h, self._t, self._signing_key
        )
        self.state = ClientState.WAIT_FP_LIST
        entry = self._own_fingerprint
        if self._server_key is not None:
            entry += self._server_signature  # so that the others can keep it as evidence
        return [(MsgType.FINGERPRINT, entry)]

    def _on_fingerprint_list(self, body: bytes) -> Outgoing:
        """Step 3, second half: upload only if every client signed our h and our T.

        The check raises on any difference, so the upload cannot be reached without it.
        After an upload it would be too late to notice an attack.
        """
        if self._server_key is not None:
            # First, because the check below ends the round when an entry differs.
            body = self._keep_evidence(body)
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

    def _keep_evidence(self, body: bytes) -> bytes:
        """Look for evidence in a signed fingerprint list and store it (section 12a).

        Returns the list without the server's signatures, for the check of defence B.
        """
        if len(body) != self.cohort.n * SIGNED_FINGERPRINT_BYTES:
            raise ProtocolError("the signed fingerprint list has the wrong length")
        entries = [
            (entry[:FINGERPRINT_BYTES], entry[FINGERPRINT_BYTES:])
            for entry in split_evenly(body, SIGNED_FINGERPRINT_BYTES)
        ]
        plain_list = b"".join(fingerprint_body for fingerprint_body, _ in entries)

        # Our own statement comes from our memory, not from the server, which could have
        # changed it to spoil the record.
        entries[self.client_id - 1] = (self._own_fingerprint, self._server_signature)
        # DS-16: the result is only stored. Even an unexpected error must not change what the
        # client does, so every exception is caught here, unlike in handle.
        try:
            self.evidence = find_evidence(
                self.last_round, self.client_id, entries, self._server_key, self._roster
            )
        except Exception:
            self.evidence = None
        return plain_list

    def _on_survivors(self, body: bytes) -> Outgoing:
        """Step 5: check the survivor list and sign it. The state allows this once (DS-21)."""
        self._flags = check_survivors(body, self.last_round, self.client_id, self.cohort)
        self._own_survivor_sig = sign_survivors(
            self.last_round, self._t, self._flags, self._signing_key
        )
        self.survivors = survivors_of(self._flags)
        self.state = ClientState.WAIT_UNMASK_REQUEST
        reply = make_survivor_sig(
            self.last_round, self.client_id, self._flags, self._own_survivor_sig
        )
        return [(MsgType.SURVIVOR_SIG, reply)]

    def _on_unmask_request(self, body: bytes) -> Outgoing:
        """Step 6: release one share for each client, if enough clients signed our list."""
        check_unmask_request(
            body,
            self.last_round,
            self.client_id,
            self._flags,
            self._own_survivor_sig,
            self._t,
            self._roster,
        )
        reply = release_shares(
            self.last_round, self.client_id, self._flags, self._held, self.cohort
        )
        # DS-20: what is gone cannot be released a second time.
        self._held = None
        self.state = ClientState.WAIT_RESULT
        return [(MsgType.UNMASK_SHARES, reply)]

    def _on_result(self, body: bytes) -> Outgoing:
        """The end of a round: decode the sum. Its value cannot be checked (section 1)."""
        if body[:ROUND_BYTES] != pack_round(self.last_round):
            raise ProtocolError("the result is for another round")
        self.result = decode_sum(bytes_to_vector(body[ROUND_BYTES:], D))
        if not self.recovery:
            self.survivors = self.cohort.ids
        self.average = self.result / len(self.survivors)
        self.completed_rounds += 1
        self._erase_round()
        self.state = ClientState.IDLE
        return []

    # --- training, masking and the end of a round

    def _upload(self) -> Outgoing:
        """Step 4: train, encode, mask and send."""
        msg = self._round_msg
        u = compute_update(
            msg.W1, msg.b1, msg.W2, msg.b2, msg.learning_rate, self._x, self._label,
            local_steps=msg.local_steps,
        )
        # Raises if the update is not finite. This is a second guard: the limits on the
        # weights, the learning rate, the steps and the sample make it unreachable (DS-15).
        q = encode_update(u)
        y = apply_masks(q, self.client_id, self._make_masks(), self.cohort)
        if self.recovery:
            # Even a server that can remove every pairwise mask cannot remove this one.
            y += self_mask(self._seed, self.last_round, self.client_id)

        self.encoded_update = q
        self.uploaded = True
        self.state = ClientState.WAIT_SURVIVORS if self.recovery else ClientState.WAIT_RESULT
        body = pack_round(self.last_round) + pack_id(self.client_id) + vector_to_bytes(y)
        return [(MsgType.MASKED_UPDATE, body)]

    def _make_masks(self) -> dict[int, np.ndarray]:
        """Derive the mask shared with each of the other clients (section 7).

        The DH secrets and mask keys are local variables on purpose: they are never stored
        in the object, so nothing keeps them after this method returns.
        """
        # Defence A: with h in the key derivation, masks cancel only between clients that
        # received the same round message.
        bound_h = self._h if self.defence_a else None
        masks = {}
        for j in self.cohort.ids:
            if j == self.client_id:
                continue
            secret = shared_secret(self._dh_key, self._pubs[j])
            key = derive_mask_key(secret, self.last_round, self.client_id, j, bound_h)
            masks[j] = mask_vector(key)
        return masks

    def _abort(self, reason: str) -> Outgoing:
        """End the round without a result. The reason stays local; the server gets no detail."""
        self._erase_round()
        self.survivors = None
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
        self._server_signature = None
        # Section 12b.
        self._channel_key = None
        self._cpubs = None
        self._seed = None
        self._held = None  # client id -> its share pair (share of x, share of b)
        self._flags = None
        self._own_survivor_sig = None
