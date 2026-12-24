"""The malicious servers (design specification, sections 10 and 12b).

None of them breaks any cryptography. MaliciousServer sends different round messages to
different clients, so that only the target contributes to the sum. The masks cancel as
usual, and the sum is then the target's own update. DifferencingServer compares the sums
of two honest rounds instead.
"""

from dataclasses import replace

import numpy as np

from secagg.encoding import decode_sum
from secagg.model import unflatten
from secagg.params import CLIENT_IDS, D, N_OUT
from secagg.roundmsg import encode
from secagg.server import Server, ServerState
from secagg.wire import MsgType

# W1, b1 and W2. The last N_OUT positions are b2, whose gradient cannot be suppressed.
ATTACKED_POSITIONS = slice(0, D - N_OUT)

VARIANTS = ("suppression", "learning_rate")  # the kinds of model inconsistency
DIFFERENCE = "difference"  # the attack of DifferencingServer, which needs recovery


class MaliciousServer(Server):
    """A server that isolates one target. Only round_message_for differs."""

    def __init__(self, weights, learning_rate, target_id, *, variant="suppression", **options):
        """Take the arguments of Server, the client to attack and the kind of attack.

        With a signing key this server signs each of its different messages, because the
        clients refuse an unsigned one. That is what gives them evidence (section 12a).
        """
        super().__init__(weights, learning_rate, **options)
        if target_id not in CLIENT_IDS:
            raise ValueError("target id must be 1..5")
        if variant not in VARIANTS:
            raise ValueError("unknown attack variant")
        self.target_id = target_id
        self.variant = variant

    def round_message_for(self, client_id: int) -> bytes:
        """Return the honest message for the target and a rigged one for the others."""
        if client_id == self.target_id:
            return super().round_message_for(client_id)

        # Everything else stays as in the honest message, the number of local steps included.
        honest = self._honest_message(self.round_no)
        if self.variant == "suppression":
            # z1 = 0·x - 1 < 0 for every input, so every ReLU is off and the
            # gradients of W1, b1 and W2 are exactly zero. W1 and b1 then stay as they are,
            # so this also holds in every further local step.
            rigged = replace(
                honest, W1=np.zeros_like(honest.W1), b1=np.full_like(honest.b1, -1.0)
            )
        else:
            # Honest weights, but the update is -0 * gradient = 0 at every position.
            # This is why the fingerprint must cover the learning rate too (DS-7).
            rigged = replace(honest, learning_rate=0.0)
        return encode(rigged)


class DifferencingServer(Server):
    """Shows the stated limit of dropout recovery (section 12b): it compares two rounds.

    Every client gets the same honest message in each round, so neither defence sees anything
    wrong. The model never changes, and from the second round on the server ignores the upload
    of its target and declares it missing. The two sums then differ by the target's update.
    """

    def __init__(self, weights, learning_rate, target_id, **options):
        """Take the arguments of Server and the client to isolate. Recovery is always on."""
        super().__init__(weights, learning_rate, recovery=True, **options)
        if target_id not in CLIENT_IDS:
            raise ValueError("target id must be 1..5")
        self.target_id = target_id
        self._first_round = None

    def start_round(self, round_no: int):
        """Begin a round as an honest server does, and remember which one was the first."""
        if self._first_round is None:
            self._first_round = round_no
        return super().start_round(round_no)

    def handle(self, client_id: int, msg_type: MsgType, body: bytes):
        """Process a message, but treat the target as missing from the second round on."""
        ignored = (
            client_id == self.target_id
            and msg_type == MsgType.MASKED_UPDATE
            and self.state is ServerState.WAIT_UPDATES
            and self.round_no != self._first_round
        )
        if ignored:
            return self.client_gone(client_id)
        return super().handle(client_id, msg_type, body)

    def apply_result(self) -> None:
        """Keep the old model, so that every client computes the same update again."""


def build_server(
    weights, learning_rate, *, attack=None, target_id=1, recovery=False, **options
) -> Server:
    """Return the honest server, or the malicious one for an attack.

    `attack` is None, one of VARIANTS, or DIFFERENCE. The options are those of Server.
    """
    if attack is None:
        return Server(weights, learning_rate, recovery=recovery, **options)
    if attack == DIFFERENCE:
        return DifferencingServer(weights, learning_rate, target_id, **options)
    return MaliciousServer(
        weights, learning_rate, target_id, variant=attack, recovery=recovery, **options
    )


def difference_of_sums(first: np.ndarray, second: np.ndarray) -> np.ndarray:
    """Subtract two raw sums modulo 2^32."""
    if first.dtype != np.uint32 or second.dtype != np.uint32:
        raise ValueError("sums must be uint32 arrays")
    return first - second


def recover_target_update(raw_sum: np.ndarray) -> np.ndarray:
    """Read the target's update from the sum.

    Decoding is all that is needed, because the other clients added zero. Under
    "suppression" this holds at ATTACKED_POSITIONS, under "learning_rate" everywhere.
    """
    return decode_sum(raw_sum)


def reconstruct_input(update: np.ndarray, learning_rate: float) -> np.ndarray:
    """Rebuild the target's input picture from its update.

    For one sample gW1[k, :] = gb1[k] * x (section 9), so dividing a row of gW1 by the
    matching gb1 value gives x itself. With several local steps both are sums over the steps,
    each with the same x, so the quotient is still x. A clipped update breaks this.
    """
    if learning_rate == 0:
        raise ValueError("a learning rate of 0 leaves no gradient in the update")
    gW1, gb1, _, _ = unflatten(-update / learning_rate)
    # The largest divisor keeps the fixed-point rounding error of the update smallest.
    k = np.argmax(np.abs(gb1))
    if gb1[k] == 0:
        raise ValueError("no hidden unit was active, so the input cannot be rebuilt")
    return gW1[k, :] / gb1[k]
