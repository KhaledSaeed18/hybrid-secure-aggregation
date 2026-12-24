"""The small network and its gradient for one sample (design specification, section 9).

Shapes: W1 (hidden, inputs), b1 (hidden,), W2 (outputs, hidden), b2 (outputs,).
"""

import numpy as np

from secagg.params import D, N_HIDDEN, N_IN, N_OUT


def init_weights(seed: int):
    """Return (W1, b1, W2, b2) with He initialisation and zero biases.

    He initialisation (standard deviation sqrt(2 / inputs)) is the usual choice
    for ReLU layers. The seed makes a run repeatable; these values are not secret.
    """
    rng = np.random.default_rng(seed)
    W1 = rng.standard_normal((N_HIDDEN, N_IN)) * np.sqrt(2 / N_IN)
    W2 = rng.standard_normal((N_OUT, N_HIDDEN)) * np.sqrt(2 / N_HIDDEN)
    return W1, np.zeros(N_HIDDEN), W2, np.zeros(N_OUT)


def forward(W1, b1, W2, b2, x):
    """Return (z1, a1, z2, p) for one input x of shape (inputs,)."""
    z1 = W1 @ x + b1
    a1 = np.maximum(z1, 0.0)
    z2 = W2 @ a1 + b2
    # Subtracting the maximum does not change p but keeps exp from overflowing.
    e = np.exp(z2 - z2.max())
    p = e / e.sum()
    return z1, a1, z2, p


def loss(W1, b1, W2, b2, x, label: int) -> float:
    """Return the cross-entropy -log p[label].

    It is computed from z2 directly, so a very small p[label] does not become
    log(0).
    """
    z2 = forward(W1, b1, W2, b2, x)[2]
    shifted = z2 - z2.max()
    return float(np.log(np.exp(shifted).sum()) - shifted[label])


def gradient(W1, b1, W2, b2, x, label: int):
    """Return (gW1, gb1, gW2, gb2), the gradient of the loss (section 9)."""
    z1, a1, _, p = forward(W1, b1, W2, b2, x)
    d2 = p.copy()
    d2[label] -= 1.0  # p - onehot(label)
    # The ReLU derivative is 0 where z1 <= 0, including exactly 0.
    d1 = np.where(z1 > 0, W2.T @ d2, 0.0)
    return np.outer(d1, x), d1, np.outer(d2, a1), d2


def flatten(W1, b1, W2, b2) -> np.ndarray:
    """Join the four arrays into one vector: W1 (row order), b1, W2 (row order), b2."""
    return np.concatenate([W1.ravel(), b1, W2.ravel(), b2]).astype(np.float64)


def unflatten(v: np.ndarray):
    """Split a vector of shape (D,) back into (W1, b1, W2, b2).

    The parts are copies, so changing one of them does not change v.
    """
    if v.shape != (D,):
        raise ValueError("vector has the wrong shape")
    end_W1 = N_HIDDEN * N_IN
    end_b1 = end_W1 + N_HIDDEN
    end_W2 = end_b1 + N_OUT * N_HIDDEN
    return (
        v[:end_W1].reshape(N_HIDDEN, N_IN).copy(),
        v[end_W1:end_b1].copy(),
        v[end_b1:end_W2].reshape(N_OUT, N_HIDDEN).copy(),
        v[end_W2:].copy(),
    )


def compute_update(
    W1, b1, W2, b2, learning_rate: float, x, label: int, *, local_steps: int = 1
) -> np.ndarray:
    """Return the update u, the change of the weights over all local steps (section 9).

    For one step it is -learning_rate * gradient. Every further step takes the gradient at
    the weights that the step before has left, on the same sample.
    """
    if local_steps < 1:
        raise ValueError("there must be at least one local step")
    # With weights, a learning rate and a number of steps that passed the check of the round
    # message, nothing can overflow here (DS-15). This function does not check them. A result
    # that is not finite is rejected afterwards by encode_update, so the warning carries no
    # information.
    with np.errstate(over="ignore", invalid="ignore"):
        # u is the sum of the steps and not (new weights - old weights): in float64 (w + a) - w
        # is not always a, and one step must give exactly -learning_rate * gradient.
        u = -learning_rate * flatten(*gradient(W1, b1, W2, b2, x, label))
        start = flatten(W1, b1, W2, b2)
        for _ in range(local_steps - 1):
            # DS-15: no check here, because start + u already depends on the sample.
            u = u - learning_rate * flatten(*gradient(*unflatten(start + u), x, label))
        return u
