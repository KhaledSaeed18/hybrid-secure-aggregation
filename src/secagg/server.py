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

from secagg.cohort import Cohort
from secagg.encoding import add_mod, decode_sum
from secagg.errors import ProtocolError
from secagg.evidence import SIGNED_FINGERPRINT_BYTES, sign_model
from secagg.fingerprints import FINGERPRINT_BYTES
from secagg.kex import ADVERT_BYTES, advert_public_value, key_list_hash
from secagg.model import unflatten
from secagg.params import D, DEFAULT_CLIENTS, DEFAULT_LOCAL_STEPS, SERVER_ID
from secagg.recovery import (
    ADVERT2_BYTES,
    advert2_public_values,
    build_share_lists,
    key_list_hash2,
    make_unmask_request,
    pack_flags,
    remove_masks,
    shares_bytes,
    survivor_sig_bytes,
    unmask_shares_bytes,
)
from secagg.roundmsg import RoundMessage, encode, fingerprint
from secagg.wire import (
    ELEMENT_BYTES,
    ID_BYTES,
    ROUND_BYTES,
    MsgType,
    bytes_to_vector,
    pack_id,
    pack_round,
    vector_to_bytes,
)

PerClient = dict[int, list[tuple[MsgType, bytes]]]  # messages to send, by client id

PREFIX_BYTES = ROUND_BYTES + ID_BYTES  # every client message begins with r and id


class ServerState(enum.Enum):
    """What the server is waiting for."""

    IDLE = "idle"
    WAIT_ADVERTS = "wait for key adverts"
    WAIT_FINGERPRINTS = "wait for fingerprints"
    WAIT_UPDATES = "wait for masked updates"
    # Only with dropout recovery (section 12b).
    WAIT_SHARES = "wait for encrypted shares"
    WAIT_SURVIVOR_SIGS = "wait for signatures of the survivor list"
    WAIT_UNMASK_SHARES = "wait for the shares that remove the masks"



def expected_messages(cohort: Cohort) -> dict:
    """Return the one legal message type of each waiting state and its fixed body length.

    Three lengths depend on the number of clients, two change with an extension (see
    Server._expected_message).
    """
    return {
        ServerState.WAIT_ADVERTS: (MsgType.KEY_ADVERT, ADVERT_BYTES),
        ServerState.WAIT_FINGERPRINTS: (MsgType.FINGERPRINT, FINGERPRINT_BYTES),
        ServerState.WAIT_UPDATES: (MsgType.MASKED_UPDATE, PREFIX_BYTES + ELEMENT_BYTES * D),
        ServerState.WAIT_SHARES: (MsgType.SHARES, shares_bytes(cohort)),
        ServerState.WAIT_SURVIVOR_SIGS: (MsgType.SURVIVOR_SIG, survivor_sig_bytes(cohort)),
        ServerState.WAIT_UNMASK_SHARES: (MsgType.UNMASK_SHARES, unmask_shares_bytes(cohort)),
    }


# With recovery on, these steps can finish without all clients.
STEPS_WITH_DROPOUTS = (
    ServerState.WAIT_UPDATES,
    ServerState.WAIT_SURVIVOR_SIGS,
    ServerState.WAIT_UNMASK_SHARES,
)


class Server:
    """Runs rounds with the clients of a cohort and adds up their masked updates."""

    def __init__(
        self,
        weights,
        learning_rate,
        *,
        cohort=Cohort(DEFAULT_CLIENTS),
        expect_fingerprints=True,
        signing_key=None,
        recovery=False,
        expect_defence_a=True,
        local_steps=DEFAULT_LOCAL_STEPS,
    ):
        """Take the starting model (W1, b1, W2, b2) and the learning rate.

        expect_fingerprints is the server's own setting for defence B. The server
        never tells the clients their switches (DS-1). With signing_key, an RSA private key,
        the server signs every round message (section 12a).

        cohort is the number of clients the server waits for. It is the server's own setting;
        a client takes its number from its roster and only compares (DS-28).

        With recovery, a round can finish without up to n - t clients (section 12b). Only then
        does the server derive mask keys itself, so only then does it need to know whether the
        clients bind them to the round message: expect_defence_a.

        local_steps is how often each client repeats the training step in a round (section 9).
        Clients refuse a number above their own limit.
        """
        if not isinstance(cohort, Cohort):
            raise ValueError("cohort must be a Cohort")
        if recovery:
            cohort.check_recovery()  # DS-29: with three clients nobody may be missing
        self.cohort = cohort
        self._expected = expected_messages(cohort)
        self.weights = tuple(array.copy() for array in weights)
        self.learning_rate = learning_rate
        self.local_steps = local_steps
        # Encode once now: weights of a wrong shape or type must fail here with a
        # ValueError and not later inside handle, which never raises.
        encode(self._honest_message(0), cohort)
        # Checked now for the same reason.
        if signing_key is not None and not isinstance(signing_key, rsa.RSAPrivateKey):
            raise ValueError("the signing key must be an RSA private key")
        self._expect_fingerprints = expect_fingerprints
        self._signing_key = signing_key
        self.recovery = recovery
        self._expect_defence_a = expect_defence_a
        self.state = ServerState.IDLE
        self.round_no = None
        self._reset_round()

    def _reset_round(self) -> None:
        """Set everything that belongs to one round to its starting value."""
        self.raw_sum = None
        self.aborted = False
        self.abort_reason = None
        self.received_updates = {}
        self.survivors = None  # whose updates are in the sum, once that is fixed
        self.active = set(self.cohort.ids)  # the clients that still take part in this round
        self._bodies = {}  # client id -> body received in the current step
        self._erase_recovery()

    def start_round(self, round_no: int) -> PerClient:
        """Begin a round: send ROUND_START to every client."""
        if self.state is not ServerState.IDLE:
            raise ValueError("a round is already running")
        body = pack_round(round_no)  # ValueError if the number is out of range
        self.round_no = round_no
        self._reset_round()
        self.state = ServerState.WAIT_ADVERTS
        return self._to_all(MsgType.ROUND_START, body)

    def round_message_for(self, client_id: int) -> bytes:
        """Return the round message for one client. An honest server ignores the id."""
        return encode(self._honest_message(self.round_no), self.cohort)

    def _honest_message(self, round_no: int) -> RoundMessage:
        return RoundMessage(
            round_no, self.learning_rate, *self.weights, local_steps=self.local_steps
        )

    def handle(self, client_id: int, msg_type: MsgType, body: bytes) -> PerClient:
        """Process one message from a client and return the messages to send.

        It never raises: a bad message aborts the round.
        """
        if self.state is ServerState.IDLE or not self.cohort.has(client_id):
            return {}
        # A late frame of an earlier round, ABORT included, must not disturb this round. A
        # greater round number or a body without a full one fails a check below.
        if len(body) >= ROUND_BYTES:
            if int.from_bytes(body[:ROUND_BYTES], "big") < self.round_no:
                return {}
        # The round went on without this client, so nothing it still sends matters. This is
        # also what discards an update that arrives after the survivor list is fixed.
        if client_id not in self.active:
            return {}
        if msg_type == MsgType.ABORT:
            if self._allows_dropouts():
                return self.client_gone(client_id)
            return self._abort(f"client {client_id} aborted")

        expected_type, expected_length = self._expected_message()
        if msg_type != expected_type:
            return self._abort(f"unexpected message type from client {client_id}")
        if len(body) != expected_length:
            return self._abort(f"wrong message length from client {client_id}")
        if body[:PREFIX_BYTES] != pack_round(self.round_no) + pack_id(client_id):
            return self._abort(f"wrong round or id from client {client_id}")
        if client_id in self._bodies:
            return self._abort(f"second message of one step from client {client_id}")
        if self.state is ServerState.WAIT_SURVIVOR_SIGS:
            if body[PREFIX_BYTES : PREFIX_BYTES + self.cohort.n] != self._flags:
                return self._abort(f"client {client_id} signed another survivor list")

        self._bodies[client_id] = body
        if self.state is ServerState.WAIT_UPDATES:
            self.received_updates[client_id] = bytes_to_vector(body[PREFIX_BYTES:], D)
        return self._finish_if_complete()

    def on_timeout(self) -> PerClient:
        """The time for this step is over.

        Without recovery a missing message ends the round (section 2). With it, the steps from
        the upload on finish without the clients that are silent, if enough have answered.
        """
        if self.state is ServerState.IDLE:
            return {}
        if not self._allows_dropouts() or len(self._bodies) < self.cohort.threshold:
            return self._abort("timeout")
        silent = self.active - set(self._bodies)
        self.active -= silent
        # If finishing the step aborts the whole round, its ABORT replaces the one made here.
        return self._abort_messages(silent) | self._finish_step()

    def client_gone(self, client_id: int) -> PerClient:
        """Learn that a client has left: its connection is closed, or it aborted.

        What it has already sent in this step still counts.
        """
        # The type check first: True is in a set of ints that holds 1.
        if self.state is ServerState.IDLE or not self.cohort.has(client_id):
            return {}
        if client_id not in self.active:
            return {}
        if not self._allows_dropouts():
            return self._abort(f"client {client_id} is gone")
        self.active.discard(client_id)
        return self._finish_if_complete()

    def decoded_sum(self) -> np.ndarray:
        """Return the sum of the last completed round as float64 values."""
        if self.raw_sum is None:
            raise ValueError("there is no sum")
        return decode_sum(self.raw_sum)

    def apply_result(self) -> None:
        """Add the average of the updates in the sum to the weights."""
        step = unflatten(self.decoded_sum() / len(self.survivors))
        # An update is already the change of the weights (section 9), so it is added.
        self.weights = tuple(old + change for old, change in zip(self.weights, step))

    def _expected_message(self) -> tuple[MsgType, int]:
        """Return the legal message type of the current state and its body length."""
        msg_type, length = self._expected[self.state]
        if self.recovery and self.state is ServerState.WAIT_ADVERTS:
            length = ADVERT2_BYTES
        if self._signing_key is not None and self.state is ServerState.WAIT_FINGERPRINTS:
            # Each client passes on the signature it received from us (section 12a).
            length = SIGNED_FINGERPRINT_BYTES
        return msg_type, length

    def _allows_dropouts(self) -> bool:
        """Whether the current step can finish without all clients (section 12b)."""
        return self.recovery and self.state in STEPS_WITH_DROPOUTS

    def _finish_if_complete(self) -> PerClient:
        """Finish the step if nobody is left to wait for. Abort if it can no longer succeed."""
        waiting = self.active - set(self._bodies)
        if len(self._bodies) + len(waiting) < self.cohort.threshold:
            return self._abort("too few clients are left")
        return {} if waiting else self._finish_step()

    def _finish_step(self) -> PerClient:
        """The messages of a step are here: answer them and move on.

        A client may be missing only with recovery, and only from the upload on.
        """
        bodies, self._bodies = self._bodies, {}
        # The lists carry the entries in the order of the ids, not of arrival (section 4).
        in_order = b"".join(bodies[client_id] for client_id in sorted(bodies))

        if self.state is ServerState.WAIT_ADVERTS:
            if self.recovery:
                self._adverts = bodies
                self.state = ServerState.WAIT_SHARES
                return self._to_all(MsgType.KEY_LIST, in_order)
            key_lists = dict.fromkeys(self.cohort.ids, in_order)
            return self._send_round_messages(bodies, MsgType.KEY_LIST, key_lists)

        if self.state is ServerState.WAIT_SHARES:
            share_lists = build_share_lists(self.round_no, bodies, self.cohort)
            return self._send_round_messages(self._adverts, MsgType.SHARE_LIST, share_lists)

        if self.state is ServerState.WAIT_FINGERPRINTS:
            self.state = ServerState.WAIT_UPDATES
            return self._to_all(MsgType.FINGERPRINT_LIST, in_order)

        if self.state is ServerState.WAIT_UPDATES:
            if self.recovery:
                return self._fix_survivors()
            # In the sum the masks of every pair cancel (section 7).
            self.survivors = self.cohort.ids
            return self._send_result(add_mod(list(self.received_updates.values())))

        if self.state is ServerState.WAIT_SURVIVOR_SIGS:
            return self._request_shares(bodies)

        return self._unmask(bodies)

    def _send_round_messages(
        self, adverts: dict[int, bytes], list_type: MsgType, lists: dict[int, bytes]
    ) -> PerClient:
        """Step 2: send each client the list that ends step 1, and then its round message."""
        round_messages = self._round_message_bodies(adverts)
        if self._expect_fingerprints:
            self.state = ServerState.WAIT_FINGERPRINTS
        else:
            self.state = ServerState.WAIT_UPDATES
        return {
            client_id: [
                (list_type, lists[client_id]),
                (MsgType.ROUND_MSG, round_messages[client_id]),
            ]
            for client_id in self.cohort.ids
        }

    def _send_result(self, raw_sum: np.ndarray) -> PerClient:
        """The end of a round: keep the sum and send it to the clients that are still here."""
        self.raw_sum = raw_sum
        self.state = ServerState.IDLE
        body = pack_round(self.round_no) + vector_to_bytes(self.raw_sum)
        return self._to_active(MsgType.RESULT, body)

    # --- the steps with dropout recovery (section 12b)

    def _fix_survivors(self) -> PerClient:
        """Step 5: from here on the list does not change, whatever still arrives."""
        self.survivors = tuple(sorted(self.received_updates))
        self._flags = pack_flags(self.survivors, self.cohort)
        self.active &= set(self.survivors)
        self.state = ServerState.WAIT_SURVIVOR_SIGS
        messages = self._to_enough(MsgType.SURVIVORS, pack_round(self.round_no) + self._flags)
        if self.aborted:
            return messages
        # A client that is only slow learns here that this round is over for it.
        left_out = set(self.cohort.ids) - set(self.survivors)
        return self._abort_messages(left_out) | messages

    def _request_shares(self, signed: dict[int, bytes]) -> PerClient:
        """Step 6: pass the signatures of the survivor list on and ask for the shares.

        They are not verified here: the clients do it, and their check is the one that counts.
        """
        signatures = {
            client_id: body[PREFIX_BYTES + self.cohort.n :] for client_id, body in signed.items()
        }
        self.state = ServerState.WAIT_UNMASK_SHARES
        request = make_unmask_request(self.round_no, self._flags, signatures, self.cohort)
        return self._to_enough(MsgType.UNMASK_REQUEST, request)

    def _unmask(self, released: dict[int, bytes]) -> PerClient:
        """Step 7: rebuild what the shares give and take the masks off the sum."""
        masked_sum = add_mod(list(self.received_updates.values()))
        pubs = {j: advert2_public_values(self._adverts[j])[0] for j in self.cohort.ids}
        try:
            raw_sum = remove_masks(
                masked_sum, self.round_no, self._flags, released, pubs, self._mask_fingerprints,
                self.cohort,
            )
        except ProtocolError as error:
            return self._abort(str(error))  # DS-22
        self._erase_recovery()
        return self._send_result(raw_sum)

    def _erase_recovery(self) -> None:
        """Forget what only a round with recovery needs."""
        self._adverts = None
        self._flags = None
        self._mask_fingerprints = None  # client id -> the h in its mask keys, or None

    def _to_enough(self, msg_type: MsgType, body: bytes) -> PerClient:
        """Address the clients that are still here, or abort if they are too few to go on."""
        if len(self.active) < self.cohort.threshold:
            return self._abort("too few clients are left")
        return self._to_active(msg_type, body)

    def _abort_messages(self, client_ids) -> PerClient:
        """Tell some clients that this round is over for them. It goes on for the others."""
        body = pack_round(self.round_no) + pack_id(SERVER_ID)
        return {client_id: [(MsgType.ABORT, body)] for client_id in sorted(client_ids)}

    # --- helpers

    def _round_message_bodies(self, adverts: dict[int, bytes]) -> dict[int, bytes]:
        """Return the ROUND_MSG body for each client, signed if the server has a key.

        The signature covers T, so it belongs to the fresh DH keys of this run (section 12a).
        """
        messages = {client_id: self.round_message_for(client_id) for client_id in self.cohort.ids}
        if self.recovery:
            # Each client binds its mask keys to what it received, so a server that sends
            # different messages has to remember which one went to whom.
            self._mask_fingerprints = {
                client_id: fingerprint(message) if self._expect_defence_a else None
                for client_id, message in messages.items()
            }
        if self._signing_key is None:
            return messages
        t = self._key_list_hash(adverts)
        return {
            client_id: message
            + sign_model(self.round_no, t, fingerprint(message), self._signing_key)
            for client_id, message in messages.items()
        }

    def _key_list_hash(self, adverts: dict[int, bytes]) -> bytes:
        """Compute T from the adverts of all clients, as the clients do."""
        if self.recovery:
            values = {i: advert2_public_values(adverts[i]) for i in self.cohort.ids}
            pubs = {i: pub for i, (pub, _) in values.items()}
            cpubs = {i: cpub for i, (_, cpub) in values.items()}
            return key_list_hash2(self.round_no, pubs, cpubs, self.cohort)
        pubs = {i: advert_public_value(adverts[i]) for i in self.cohort.ids}
        return key_list_hash(self.round_no, pubs, self.cohort)

    def _abort(self, reason: str) -> PerClient:
        """Stop the round and tell every client. The reason stays local (section 4)."""
        self.aborted = True
        self.abort_reason = reason
        self.raw_sum = None
        self.survivors = None
        self._bodies = {}
        self._erase_recovery()
        self.state = ServerState.IDLE
        return self._to_all(MsgType.ABORT, pack_round(self.round_no) + pack_id(SERVER_ID))

    def _to_all(self, msg_type: MsgType, body: bytes) -> PerClient:
        """Address the same message to every client."""
        return {client_id: [(msg_type, body)] for client_id in self.cohort.ids}

    def _to_active(self, msg_type: MsgType, body: bytes) -> PerClient:
        """Address the same message to every client that still takes part in the round."""
        return {client_id: [(msg_type, body)] for client_id in sorted(self.active)}
