"""The gradient suppression attack (design specification, section 10).

The malicious server breaks no cryptography. It sends different round messages to
different clients, so that only the target contributes to the sum. The masks cancel
as usual, and the sum is then the target's own update.
"""

import numpy as np

from secagg.encoding import decode_sum
from secagg.model import unflatten
from secagg.params import CLIENT_IDS, D, N_OUT
from secagg.roundmsg import RoundMessage, encode
from secagg.server import Server

# W1, b1 and W2. The last N_OUT positions are b2, whose gradient cannot be suppressed.
ATTACKED_POSITIONS = slice(0, D - N_OUT)

VARIANTS = ("suppression", "learning_rate")


class MaliciousServer(Server):
    """A server that isolates one target. Only round_message_for differs."""

    def __init__(
        self,
        weights,
        learning_rate,
        target_id,
        *,
        variant="suppression",
        expect_fingerprints=True,
        signing_key=None,
    ):
        """Take the arguments of Server, the client to attack and the kind of attack."""
        # With a signing key this server signs each of its different messages, because the
        # clients refuse an unsigned one. That is what gives them evidence (section 12a).
        super().__init__(
            weights,
            learning_rate,
            expect_fingerprints=expect_fingerprints,
            signing_key=signing_key,
        )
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

        W1, b1, W2, b2 = self.weights
        learning_rate = self.learning_rate
        if self.variant == "suppression":
            # z1 = 0·x - 1 < 0 for every input, so every ReLU is off and the
            # gradients of W1, b1 and W2 are exactly zero.
            W1 = np.zeros_like(W1)
            b1 = np.full_like(b1, -1.0)
        else:
            # Honest weights, but the update is -0 * gradient = 0 at every position.
            # This is why the fingerprint must cover the learning rate too (DS-7).
            learning_rate = 0.0
        return encode(RoundMessage(self.round_no, learning_rate, W1, b1, W2, b2))


def recover_target_update(raw_sum: np.ndarray) -> np.ndarray:
    """Read the target's update from the sum.

    Decoding is all that is needed, because the other clients added zero. Under
    "suppression" this holds at ATTACKED_POSITIONS, under "learning_rate" everywhere.
    """
    return decode_sum(raw_sum)


def reconstruct_input(update: np.ndarray, learning_rate: float) -> np.ndarray:
    """Rebuild the target's input picture from its update.

    For one sample gW1[k, :] = gb1[k] * x (section 9), so dividing a row of gW1 by the
    matching gb1 value gives x itself.
    """
    if learning_rate == 0:
        raise ValueError("a learning rate of 0 leaves no gradient in the update")
    gW1, gb1, _, _ = unflatten(-update / learning_rate)
    # The largest divisor keeps the fixed-point rounding error of the update smallest.
    k = np.argmax(np.abs(gb1))
    if gb1[k] == 0:
        raise ValueError("no hidden unit was active, so the input cannot be rebuilt")
    return gW1[k, :] / gb1[k]
