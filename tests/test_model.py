"""Tests of the model and the training step (design specification, sections 9 and 10)."""

import warnings

import numpy as np
import pytest

from secagg import params
from secagg.encoding import encode_update
from secagg.errors import ProtocolError
from secagg.model import (compute_update, flatten, forward, gradient, init_weights, loss,
                          unflatten)

LABEL = 3
SHAPES = [(32, 784), (32,), (10, 32), (10,)]


def sample(seed=11):
    """One input with values in [0, 1]."""
    return np.random.default_rng(seed).uniform(0.0, 1.0, 784)


def suppressed_weights():
    """The weights of the attack: W1 = 0 and b1 = -1, the last layer unchanged."""
    _, _, W2, b2 = init_weights(4)
    return np.zeros((32, 784)), np.full(32, -1.0), W2, b2


def softmax_by_hand(z):
    """Softmax, shifted by the maximum."""
    e = np.exp(z - z.max())
    return e / e.sum()


def test_init_weights_have_the_right_shapes_and_dtype():
    """Section 9: the network is 784, 32, 10 in float64."""
    for array, shape in zip(init_weights(0), SHAPES):
        assert array.shape == shape
        assert array.dtype == np.float64


def test_init_weights_are_the_same_for_the_same_seed():
    """Section 9: initialisation is deterministic per seed."""
    for first, second in zip(init_weights(7), init_weights(7)):
        assert np.array_equal(first, second)


def test_init_weights_differ_between_seeds():
    """Section 9: the seed decides the weights."""
    a, b = init_weights(1), init_weights(2)
    assert not np.array_equal(a[0], b[0])
    assert not np.array_equal(a[2], b[2])


def test_init_biases_are_zero():
    """Section 9: both bias vectors start at zero."""
    _, b1, _, b2 = init_weights(3)
    assert not b1.any()
    assert not b2.any()


def test_init_weights_have_the_he_standard_deviation():
    """Section 9: He initialisation, standard deviation sqrt(2 / inputs of the layer)."""
    W1, _, W2, _ = init_weights(3)
    assert W1.std() == pytest.approx(np.sqrt(2 / 784), rel=0.05)
    assert W2.std() == pytest.approx(np.sqrt(2 / 32), rel=0.2)


def test_forward_matches_the_formulas():
    """Section 9: z1, a1, z2 and p."""
    W1, b1, W2, b2 = init_weights(1)
    x = sample()
    z1, a1, z2, p = forward(W1, b1, W2, b2, x)
    expected_z1 = W1 @ x + b1
    expected_a1 = np.where(expected_z1 > 0, expected_z1, 0.0)
    expected_z2 = W2 @ expected_a1 + b2
    assert np.allclose(z1, expected_z1, rtol=1e-12, atol=1e-12)
    assert np.allclose(a1, expected_a1, rtol=1e-12, atol=1e-12)
    assert np.allclose(z2, expected_z2, rtol=1e-12, atol=1e-12)
    assert np.allclose(p, softmax_by_hand(expected_z2), rtol=1e-12, atol=1e-12)


def test_probabilities_are_positive_and_sum_to_one():
    """Section 9: p is a softmax output."""
    p = forward(*init_weights(2), sample())[3]
    assert p.shape == (10,)
    assert np.all(p > 0)
    assert p.sum() == pytest.approx(1.0, abs=1e-12)


def test_loss_is_minus_the_log_of_the_probability_of_the_label():
    """Section 9: cross-entropy of one sample."""
    weights = init_weights(2)
    x = sample()
    p = forward(*weights, x)[3]
    for label in range(10):
        assert loss(*weights, x, label) == pytest.approx(-np.log(p[label]), rel=1e-12)


@pytest.mark.parametrize("logits", [
    [10000.0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [10000.0] * 10,
    [-10000.0] * 10,
])
def test_softmax_is_stable_for_very_large_logits(logits):
    """Section 9: no overflow and no NaN in the probabilities."""
    logits = np.array(logits)
    zero_w1 = np.zeros((32, 784))
    p = forward(zero_w1, np.zeros(32), np.zeros((10, 32)), logits, sample())[3]
    assert np.all(np.isfinite(p))
    assert p.sum() == pytest.approx(1.0, abs=1e-12)
    assert np.allclose(p, softmax_by_hand(logits), atol=1e-12)


def test_gradient_has_the_shapes_of_the_weights():
    """Section 9: one gradient value per parameter."""
    for array, shape in zip(gradient(*init_weights(1), sample(), LABEL), SHAPES):
        assert array.shape == shape
        assert array.dtype == np.float64


@pytest.mark.parametrize("which", [0, 1, 2, 3], ids=["W1", "b1", "W2", "b2"])
def test_gradient_agrees_with_central_finite_differences(which):
    """Section 9: the hand-written gradient is the derivative of loss()."""
    W1, b1, W2, b2 = init_weights(1)
    x = sample()
    weights = [W1, b1, W2, b2]
    analytic = gradient(*weights, x, LABEL)[which]

    # only hidden units that are clearly active, so a small step cannot cross the ReLU kink
    active = np.flatnonzero(W1 @ x + b1 > 0.01)
    assert active.size >= 3
    bright = np.flatnonzero(x > 0.1)
    rng = np.random.default_rng(20)
    if which == 0:
        coordinates = [(rng.choice(active), rng.choice(bright)) for _ in range(20)]
    elif which == 1:
        coordinates = [(h,) for h in active[:10]]
    elif which == 2:
        coordinates = [(k, rng.choice(active)) for k in range(10)]
    else:
        coordinates = [(k,) for k in range(10)]

    step = 1e-6
    for index in coordinates:
        saved = weights[which][index]
        weights[which][index] = saved + step
        above = loss(*weights, x, LABEL)
        weights[which][index] = saved - step
        below = loss(*weights, x, LABEL)
        weights[which][index] = saved
        numeric = (above - below) / (2 * step)
        assert analytic[index] == pytest.approx(numeric, rel=1e-5, abs=1e-9)


def test_the_relu_derivative_at_exactly_zero_is_zero():
    """Section 9: with z1 = 0 nothing flows back into the first layer."""
    _, _, W2, b2 = init_weights(4)
    W1, b1 = np.zeros((32, 784)), np.zeros(32)
    assert not forward(W1, b1, W2, b2, sample())[0].any()
    gW1, gb1, gW2, gb2 = gradient(W1, b1, W2, b2, sample(), LABEL)
    assert not gW1.any()
    assert not gb1.any()
    assert not gW2.any()
    assert gb2.any()


@pytest.mark.parametrize("x", [np.zeros(784), np.ones(784), sample(1), sample(2)],
                         ids=["zeros", "ones", "random1", "random2"])
def test_suppressed_weights_give_exactly_zero_gradients_except_the_last_bias(x):
    """Section 10: gW1, gb1 and gW2 are exactly zero for any input, gb2 is not."""
    gW1, gb1, gW2, gb2 = gradient(*suppressed_weights(), x, LABEL)
    assert not gW1.any()
    assert not gb1.any()
    assert not gW2.any()
    assert gb2.any()


def test_suppressed_weights_give_an_encoded_update_that_is_zero_at_the_attacked_positions():
    """Section 10: only the last ten positions, those of b2, can be non-zero."""
    q = encode_update(compute_update(*suppressed_weights(), 0.5, sample(), LABEL))
    assert not q[:25440].any()
    assert q[25440:].any()


def test_a_learning_rate_of_zero_gives_an_update_that_is_zero_everywhere():
    """Section 10, second variant: the whole update is exactly zero."""
    u = compute_update(*init_weights(1), 0.0, sample(), LABEL)
    assert u.shape == (params.D,)
    assert not u.any()
    assert not encode_update(u).any()


def test_update_is_minus_the_learning_rate_times_the_flat_gradient():
    """Section 8: u = -learning_rate * gradient."""
    weights = init_weights(1)
    x = sample()
    u = compute_update(*weights, 0.25, x, LABEL)
    expected = -0.25 * flatten(*gradient(*weights, x, LABEL))
    assert u.dtype == np.float64
    assert u.shape == (params.D,)
    assert np.array_equal(u, expected)


@pytest.mark.parametrize("index, array, position", [
    (0, 0, (0, 0)),
    (1, 0, (0, 1)),
    (784, 0, (1, 0)),
    (25087, 0, (31, 783)),
    (25088, 1, (0,)),
    (25120, 2, (0, 0)),
    (25121, 2, (0, 1)),
    (25152, 2, (1, 0)),
    (25440, 3, (0,)),
    (25449, 3, (9,)),
])
def test_flat_order_is_w1_b1_w2_b2_in_row_order(index, array, position):
    """Section 8: the order of the D values."""
    weights = [np.zeros(shape) for shape in SHAPES]
    weights[array][position] = 1.0
    v = flatten(*weights)
    assert v.shape == (25450,)
    assert v.dtype == np.float64
    assert np.flatnonzero(v).tolist() == [index]


def test_unflatten_undoes_flatten():
    """Section 9: the two functions are inverses."""
    weights = init_weights(9)
    for original, restored in zip(weights, unflatten(flatten(*weights))):
        assert restored.shape == original.shape
        assert np.array_equal(restored, original)


def test_flatten_undoes_unflatten():
    """Section 9: the two functions are inverses."""
    v = np.random.default_rng(3).standard_normal(params.D)
    assert np.array_equal(flatten(*unflatten(v)), v)


@pytest.mark.parametrize("shape", [(25449,), (25451,), (25450, 1), (1, 25450), (0,)])
def test_unflatten_rejects_a_wrong_shape(shape):
    """Section 9: a flat vector has exactly D values."""
    with pytest.raises(ValueError):
        unflatten(np.zeros(shape))


def test_finite_weights_so_large_that_the_update_is_not_finite_end_in_an_error():
    """Sections 8 and 13: a non-finite gradient must never be encoded."""
    W1 = np.full((32, 784), 1e200)
    W2 = np.full((10, 32), 1e200)
    with np.errstate(all="ignore"):
        u = compute_update(W1, np.zeros(32), W2, np.zeros(10), 0.5, np.ones(784), LABEL)
    assert not np.all(np.isfinite(u))
    with pytest.raises(ProtocolError):
        encode_update(u)


def test_huge_weights_in_both_layers_give_no_warning_and_cannot_be_encoded():
    """Sections 8 and 13: a non-finite update is stopped by the encoder, silently until then."""
    W1 = np.full((32, 784), 1e200)
    W2 = np.full((10, 32), 1e200)
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        u = compute_update(W1, np.zeros(32), W2, np.zeros(10), 0.5, np.ones(784), LABEL)
    with pytest.raises(ProtocolError):
        encode_update(u)


def test_huge_output_biases_of_alternating_sign_give_no_warning():
    """Section 13: finite weights from the server must not cause numeric warnings."""
    W1, b1, W2, _ = init_weights(1)
    b2 = np.array([1.7e308, -1.7e308] * 5)
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        compute_update(W1, b1, W2, b2, 0.5, sample(), LABEL)


def test_unflatten_returns_copies_of_the_vector():
    """Section 9: changing a weight array must not change the flat vector."""
    v = np.zeros(params.D)
    for array in unflatten(v):
        array[...] = 1.0
    assert not v.any()


def weights_at_the_limit(signs):
    """Weights whose absolute value is WEIGHT_LIMIT everywhere."""
    if signs == "positive":
        return [np.full(shape, params.WEIGHT_LIMIT) for shape in SHAPES]
    if signs == "negative":
        return [np.full(shape, -params.WEIGHT_LIMIT) for shape in SHAPES]
    rng = np.random.default_rng(15)
    return [params.WEIGHT_LIMIT * rng.choice([-1.0, 1.0], size=shape) for shape in SHAPES]


@pytest.mark.parametrize("x", [np.ones(784), np.zeros(784), sample(1)],
                         ids=["ones", "zeros", "random"])
@pytest.mark.parametrize("signs", ["positive", "negative", "random"])
def test_weights_at_the_limit_give_a_finite_update_that_can_be_encoded(signs, x):
    """DS-15: whether a client aborts never depends on its sample."""
    weights = weights_at_the_limit(signs)
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        u = compute_update(*weights, 1.0, x, LABEL)
        assert np.all(np.isfinite(u))
        assert encode_update(u).shape == (params.D,)
