"""Training over several rounds, with and without protection (design sections 8 and 9).

The protected run and plain federated averaging start from the same weights and use the
same samples. The only difference between them is the rounding of the fixed-point encoding.
"""

from dataclasses import dataclass

import numpy as np

from secagg.encoding import decode_sum
from secagg.local import run_round
from secagg.model import compute_update, flatten, forward, loss, unflatten
from secagg.params import N_CLIENTS, SCALE

# Largest difference per weight after one round, if nothing was clipped (section 8): a client
# rounds a value by at most half a step of 1 / SCALE, and an average of errors is no larger.
ROUNDING_BOUND = 0.5 / SCALE


@dataclass(frozen=True)
class TrainingHistory:
    """How the model changed. Entry 0 of both lists is the model before the first round."""

    losses: tuple[float, ...]  # mean loss over the samples
    correct: tuple[int, ...]   # how many samples the model classifies correctly
    weights: tuple             # (W1, b1, W2, b2) after the last completed round
    completed_rounds: int


def mean_loss(weights, samples) -> float:
    """Return the mean loss over the samples."""
    return float(np.mean([loss(*weights, x, label) for x, label in samples.values()]))


def count_correct(weights, samples) -> int:
    """Count the samples whose largest output is at the position of their label."""
    correct = 0
    for x, label in samples.values():
        p = forward(*weights, x)[3]
        if p.argmax() == label:
            correct += 1
    return correct


def plain_round(weights, learning_rate, samples) -> tuple:
    """Return the weights after one round of federated averaging with no protection."""
    updates = [compute_update(*weights, learning_rate, x, label) for x, label in samples.values()]
    # An update is already -learning_rate * gradient (section 8), so it is added.
    return unflatten(flatten(*weights) + np.mean(updates, axis=0))


def train_plain(weights, learning_rate, samples, rounds) -> TrainingHistory:
    """Repeat plain_round and record the model after each round."""
    models = [weights]
    for _ in range(rounds):
        models.append(plain_round(models[-1], learning_rate, samples))
    return _history(models, samples)


def weights_from_sums(weights, raw_sums, counts=None) -> list[tuple]:
    """Return the weights after each sum, computed the way the server does it.

    counts gives the number of updates in each sum. It is needed only if clients were missing
    (section 12b); without it every sum has five.
    """
    raw_sums = list(raw_sums)
    counts = [N_CLIENTS] * len(raw_sums) if counts is None else list(counts)
    if len(counts) != len(raw_sums):
        raise ValueError("there must be one count for each sum")
    models = []
    vector = flatten(*weights)
    for raw_sum, count in zip(raw_sums, counts):
        vector = vector + decode_sum(raw_sum) / count
        models.append(unflatten(vector))
    return models


def history_from_sums(weights, raw_sums, samples, counts=None) -> TrainingHistory:
    """Rebuild the history of a protected run from its starting weights and its sums."""
    return _history([weights, *weights_from_sums(weights, raw_sums, counts)], samples)


def train_secure(server, clients, samples, rounds, *, first_round=0) -> TrainingHistory:
    """Run protected rounds in one process. Stop at the first one that does not complete."""
    if rounds < 1:
        raise ValueError("rounds must be at least 1")
    models = [server.weights]
    for round_no in range(first_round, first_round + rounds):
        if not run_round(server, clients, round_no).completed:
            break
        server.apply_result()  # this replaces server.weights and leaves the old arrays alone
        models.append(server.weights)
    return _history(models, samples)


def max_difference(weights_a, weights_b) -> float:
    """Return the largest absolute difference over all weights."""
    return float(np.abs(flatten(*weights_a) - flatten(*weights_b)).max())


def _history(models, samples) -> TrainingHistory:
    """Describe a list of models: the starting one, then one for each completed round."""
    return TrainingHistory(
        losses=tuple(mean_loss(weights, samples) for weights in models),
        correct=tuple(count_correct(weights, samples) for weights in models),
        # Copies, so that changing the result cannot change the caller's or server's arrays.
        weights=tuple(array.copy() for array in models[-1]),
        completed_rounds=len(models) - 1,
    )
