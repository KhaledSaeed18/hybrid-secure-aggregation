"""The malicious servers (design specification, sections 10, 12b and 12d).

None of them breaks any cryptography. MaliciousServer sends different round messages to
different clients, so that only the target contributes to the sum. The masks cancel as
usual, and the sum is then the target's own update. DifferencingServer compares the sums
of two honest rounds instead. SameModelServer sends everyone the same rigged model, which
neither defence can see.
"""

import statistics
from dataclasses import replace

import numpy as np

from secagg.encoding import decode_sum
from secagg.model import unflatten
from secagg.params import D, N_HIDDEN, N_IN, N_OUT
from secagg.roundmsg import encode
from secagg.server import Server, ServerState
from secagg.wire import MsgType

# W1, b1 and W2. The last N_OUT positions are b2, whose gradient cannot be suppressed.
ATTACKED_POSITIONS = slice(0, D - N_OUT)

VARIANTS = ("suppression", "learning_rate")  # the kinds of model inconsistency
DIFFERENCE = "difference"  # the attack of DifferencingServer, which needs recovery
SAME_MODEL = "same_model"  # the attack of SameModelServer (section 12d)
SAME_MODEL_SEED = 0  # the seed of the projection w; published, not secret


class MaliciousServer(Server):
    """A server that isolates one target. Only round_message_for differs."""

    def __init__(self, weights, learning_rate, target_id, *, variant="suppression", **options):
        """Take the arguments of Server, the client to attack and the kind of attack.

        With a signing key this server signs each of its different messages, because the
        clients refuse an unsigned one. That is what gives them evidence (section 12a).
        """
        super().__init__(weights, learning_rate, **options)
        self.cohort.check_id(target_id)  # the number of clients the server itself uses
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
        return encode(rigged, self.cohort)


class DifferencingServer(Server):
    """Shows the stated limit of dropout recovery (section 12b): it compares two rounds.

    Every client gets the same honest message in each round, so neither defence sees anything
    wrong. The model never changes, and from the second round on the server ignores the upload
    of its target and declares it missing. The two sums then differ by the target's update.
    """

    def __init__(self, weights, learning_rate, target_id, **options):
        """Take the arguments of Server and the client to isolate. Recovery is always on."""
        super().__init__(weights, learning_rate, recovery=True, **options)
        self.cohort.check_id(target_id)  # the number of clients the server itself uses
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


def bin_thresholds() -> np.ndarray:
    """Return c_0 < ... < c_31: the (k + 1) / 33 quantiles of the standard normal distribution.

    The 32 thresholds cut the expected range of the projection into 33 bins of equal
    probability (section 12d).
    """
    normal = statistics.NormalDist()
    return np.array([normal.inv_cdf((k + 1) / (N_HIDDEN + 1)) for k in range(N_HIDDEN)])


def same_model_weights(seed: int = SAME_MODEL_SEED):
    """Return the rigged model (W1, b1, W2, b2) of section 12d, the same for every client.

    Every row of W1 is the same projection w, scaled so that w·x is about standard normal for
    an image with a quarter of its pixels inked. Unit k is active when w·x > c_k. Every
    column of W2 is the same vector, so every active unit of one client gets the same d1.
    """
    r = np.random.default_rng(seed).standard_normal(N_IN)
    w = r / np.sqrt(0.25 * N_IN)
    W1 = np.tile(w, (N_HIDDEN, 1))
    b1 = -bin_thresholds()
    W2 = np.tile(np.linspace(-1.0, 1.0, N_OUT)[:, None], (1, N_HIDDEN))
    return W1, b1, W2, np.zeros(N_OUT)


def client_bin(x, seed: int = SAME_MODEL_SEED) -> int:
    """Return the bin of an image: -1 if w·x <= c_0, else the largest k with w·x > c_k.

    It uses the same product as the client, (W1 @ x)[0], so ties fall the same way.
    """
    W1, b1, _, _ = same_model_weights(seed)
    m = (W1 @ np.asarray(x, dtype=np.float64))[0]
    return int(np.count_nonzero(m + b1 > 0)) - 1


class SameModelServer(Server):
    """Sends every client the same rigged model: a limit of both defences (section 12d).

    Only round_message_for differs from the honest server. The learning rate and the number
    of local steps are the honest ones. The weights given to it are ignored, and the rigged
    model never changes, so every round sends the same one.
    """

    def __init__(self, weights, learning_rate, target_id, *, seed=SAME_MODEL_SEED, **options):
        """Take the arguments of Server, the client whose image is shown, and the seed of w."""
        super().__init__(weights, learning_rate, **options)
        self.cohort.check_id(target_id)  # the number of clients the server itself uses
        self.target_id = target_id
        self._rigged = same_model_weights(seed)

    def round_message_for(self, client_id: int) -> bytes:
        """Return the same rigged message for every client."""
        W1, b1, W2, b2 = self._rigged
        honest = self._honest_message(self.round_no)
        return encode(replace(honest, W1=W1, b1=b1, W2=W2, b2=b2), self.cohort)


def rebuild_images(update: np.ndarray, learning_rate: float) -> dict[int, np.ndarray]:
    """Read the image of every bin out of a summed update (section 12d).

    update is decode_sum(raw_sum). The bin j is the difference of the rows j and j + 1 of
    the summed gradient, the top bin the last row alone. A bin whose difference in b1 is
    exactly zero held no client and is left out; one client gives its image exactly, several
    a mixture.
    """
    if learning_rate == 0:
        raise ValueError("a learning rate of 0 leaves no gradient in the update")
    gW1, gb1, _, _ = unflatten(-update / learning_rate)
    rows = np.vstack([gW1[:-1] - gW1[1:], gW1[-1:]])
    divisors = np.concatenate([gb1[:-1] - gb1[1:], gb1[-1:]])
    return {j: rows[j] / divisors[j] for j in range(N_HIDDEN) if divisors[j] != 0}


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
    if attack == SAME_MODEL:
        return SameModelServer(weights, learning_rate, target_id, recovery=recovery, **options)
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
