"""Training over several rounds: training.py (interfaces: Training over Several Rounds).

The rounds run in one process. A protected round costs about 0.2 s, so the 20-round run is
made once for the whole module.
"""
import numpy as np
import pytest

from secagg import data, local, model, params, training
from secagg.attack import MaliciousServer
from secagg.client import Client
from secagg.encoding import decode_sum, encode_update
from secagg.server import Server

IDS = (1, 2, 3, 4, 5)
RATE = 0.1
SHAPES = [(32, 784), (32,), (10, 32), (10,)]


def make_samples():
    return {i: data.default_sample(i) for i in IDS}


def make_clients(signing_keys, roster):
    return {i: Client(i, signing_keys[i], roster, data.default_sample(i)) for i in IDS}


def make_server():
    return Server(model.init_weights(0), RATE)


def copy_of(weights):
    return tuple(array.copy() for array in weights)


def same_weights(a, b):
    """Exactly equal, array by array."""
    return all(np.array_equal(x, y) for x, y in zip(a, b, strict=True))


def close_weights(a, b):
    """Equal up to float rounding."""
    return all(np.allclose(x, y, rtol=0, atol=1e-14) for x, y in zip(a, b, strict=True))


def made_up_sums(count):
    """Raw sums that no round produced: encoded random vectors, different for each index."""
    rng = np.random.default_rng(5)
    return [encode_update(rng.uniform(-0.05, 0.05, params.D)) for _ in range(count)]


@pytest.fixture(scope="module")
def runs(signing_keys, roster):
    """(protected history, plain history) of 20 rounds from the same start."""
    server = make_server()
    start = copy_of(server.weights)
    secure = training.train_secure(server, make_clients(signing_keys, roster), make_samples(), 20)
    plain = training.train_plain(start, RATE, make_samples(), 20)
    return secure, plain


# --- the small functions


def test_the_rounding_bound_is_half_a_fixed_point_step():
    """Interfaces, training.py: ROUNDING_BOUND = 0.5 / SCALE."""
    assert training.ROUNDING_BOUND == 0.5 / params.SCALE


def test_mean_loss_is_the_mean_of_the_loss_over_the_samples():
    """Interfaces, training.py: mean_loss."""
    weights = model.init_weights(0)
    samples = make_samples()
    expected = sum(model.loss(*weights, x, label) for x, label in samples.values()) / 5
    assert training.mean_loss(weights, samples) == pytest.approx(expected, rel=1e-14)


@pytest.mark.parametrize("digit, expected", [(3, 1), (5, 1), (7, 0)])
def test_count_correct_counts_the_samples_labelled_with_the_largest_output(digit, expected):
    """Interfaces, training.py: count_correct, with a model that always answers one digit."""
    weights = tuple(np.zeros(shape) for shape in SHAPES)
    weights[3][digit] = 10.0
    assert training.count_correct(weights, make_samples()) == expected


def test_count_correct_counts_every_sample_that_is_right():
    """Interfaces, training.py: count_correct, with five samples of the answered digit."""
    weights = tuple(np.zeros(shape) for shape in SHAPES)
    weights[3][3] = 10.0
    samples = {i: (data.digit_image(i), 3) for i in IDS}
    assert training.count_correct(weights, samples) == 5


# --- plain_round and train_plain


def test_plain_round_adds_the_mean_of_the_five_updates():
    """Interfaces, training.py: plain_round."""
    weights = model.init_weights(0)
    updates = [model.compute_update(*weights, RATE, *data.default_sample(i)) for i in IDS]
    expected = model.unflatten(model.flatten(*weights) + np.mean(updates, axis=0))
    assert close_weights(training.plain_round(weights, RATE, make_samples()), expected)


def test_plain_round_returns_float64_arrays_of_the_model_shapes():
    """Interfaces, training.py: weights is always (W1, b1, W2, b2)."""
    result = training.plain_round(model.init_weights(0), RATE, make_samples())
    assert isinstance(result, tuple)
    assert [array.shape for array in result] == SHAPES
    assert all(array.dtype == np.float64 for array in result)


def test_plain_round_does_not_change_its_arguments():
    """Interfaces, training.py: no function changes its arguments."""
    weights = model.init_weights(0)
    samples = make_samples()
    before = copy_of(weights)
    training.plain_round(weights, RATE, samples)
    assert same_weights(weights, before)
    assert list(samples) == list(IDS)
    for i in IDS:
        assert np.array_equal(samples[i][0], data.default_sample(i)[0])
        assert samples[i][1] == i


def test_train_plain_records_the_start_and_every_round(runs):
    """Interfaces, training.py: losses and correct have rounds + 1 entries."""
    _, plain = runs
    assert len(plain.losses) == 21
    assert len(plain.correct) == 21
    assert plain.completed_rounds == 20


def test_train_plain_starts_with_the_loss_of_the_start_weights(runs):
    """Interfaces, TrainingHistory: the first entry is before the first round."""
    _, plain = runs
    start = model.init_weights(0)
    assert plain.losses[0] == pytest.approx(training.mean_loss(start, make_samples()))
    assert plain.correct[0] == training.count_correct(start, make_samples())


def test_train_plain_repeats_plain_round():
    """Interfaces, training.py: train_plain."""
    weights = model.init_weights(0)
    history = training.train_plain(weights, RATE, make_samples(), 3)
    for number in range(1, 4):
        weights = training.plain_round(weights, RATE, make_samples())
        assert history.losses[number] == pytest.approx(
            training.mean_loss(weights, make_samples()))
        assert history.correct[number] == training.count_correct(weights, make_samples())
    assert same_weights(history.weights, weights)


def test_train_plain_does_not_change_the_start_weights():
    """Interfaces, training.py: no function changes its arguments."""
    weights = model.init_weights(0)
    training.train_plain(weights, RATE, make_samples(), 2)
    assert same_weights(weights, model.init_weights(0))


def test_train_plain_learns_the_five_samples_in_20_rounds(runs):
    """Interfaces, training: the default settings train the model."""
    _, plain = runs
    assert plain.losses[-1] < plain.losses[0]
    assert plain.correct[-1] == 5


# --- weights_from_sums and history_from_sums


def test_weights_from_sums_adds_a_fifth_of_each_sum_to_the_previous_weights():
    """Interfaces, training.py: weights_from_sums does what the server does."""
    start = model.init_weights(0)
    sums = made_up_sums(3)
    results = training.weights_from_sums(start, sums, [5, 5, 5])
    assert len(results) == 3
    previous = start
    for raw_sum, result in zip(sums, results):
        expected = model.unflatten(model.flatten(*previous) + decode_sum(raw_sum) / 5)
        assert close_weights(result, expected)
        previous = result


def test_weights_from_sums_of_no_sums_is_an_empty_list():
    """Interfaces, training.py: the list is as long as raw_sums."""
    assert training.weights_from_sums(model.init_weights(0), [], []) == []


def test_weights_from_sums_does_not_change_its_arguments():
    """Interfaces, training.py: no function changes its arguments."""
    start = model.init_weights(0)
    sums = made_up_sums(2)
    training.weights_from_sums(start, sums, [5, 5])
    assert same_weights(start, model.init_weights(0))
    assert same_weights(sums, made_up_sums(2))


@pytest.mark.parametrize("count", [0, 3])
def test_history_from_sums_agrees_with_weights_from_sums(count):
    """Interfaces, training.py: history_from_sums builds a history from those weights."""
    start = model.init_weights(0)
    sums = made_up_sums(count)
    history = training.history_from_sums(start, sums, make_samples())
    steps = [start, *training.weights_from_sums(start, sums, [5] * count)]
    assert history.completed_rounds == count
    assert len(history.losses) == len(history.correct) == count + 1
    assert list(history.losses) == pytest.approx(
        [training.mean_loss(w, make_samples()) for w in steps])
    assert list(history.correct) == [training.count_correct(w, make_samples()) for w in steps]
    assert same_weights(history.weights, steps[-1])


# --- train_secure


@pytest.mark.parametrize("rounds", [0, -1])
def test_train_secure_refuses_fewer_than_one_round(signing_keys, roster, rounds):
    """Interfaces, training.py: ValueError if rounds < 1."""
    with pytest.raises(ValueError):
        training.train_secure(
            make_server(), make_clients(signing_keys, roster), make_samples(), rounds)


def test_train_secure_runs_the_rounds_and_returns_the_server_weights(signing_keys, roster):
    """Interfaces, training.py: each completed round is applied to the server."""
    server = make_server()
    clients = make_clients(signing_keys, roster)
    history = training.train_secure(server, clients, make_samples(), 3)
    assert history.completed_rounds == 3
    assert len(history.losses) == len(history.correct) == 4
    assert same_weights(history.weights, server.weights)
    assert history.losses[-1] == pytest.approx(
        training.mean_loss(server.weights, make_samples()))
    assert [clients[i].completed_rounds for i in IDS] == [3] * 5


def test_train_secure_numbers_the_rounds_from_first_round(signing_keys, roster):
    """Interfaces, training.py: rounds are numbered from first_round."""
    server = make_server()
    clients = make_clients(signing_keys, roster)
    history = training.train_secure(server, clients, make_samples(), 3, first_round=40)
    assert history.completed_rounds == 3
    assert server.round_no == 42
    assert [clients[i].last_round for i in IDS] == [42] * 5


def test_train_secure_stops_when_the_first_round_does_not_complete(signing_keys, roster):
    """Interfaces, training.py: it stops at the first round that does not complete."""
    server = MaliciousServer(model.init_weights(0), RATE, 1)
    clients = make_clients(signing_keys, roster)
    history = training.train_secure(server, clients, make_samples(), 3)
    assert history.completed_rounds == 0
    assert len(history.losses) == len(history.correct) == 1
    assert server.round_no == 0
    assert same_weights(history.weights, model.init_weights(0))
    assert same_weights(server.weights, model.init_weights(0))


class LaterAttackingServer(MaliciousServer):
    """Honest in rounds 0 and 1, then it attacks."""

    def round_message_for(self, client_id):
        if self.round_no < 2:
            return Server.round_message_for(self, client_id)
        return super().round_message_for(client_id)


def test_train_secure_keeps_the_rounds_completed_before_the_one_that_failed(
    signing_keys, roster
):
    """Interfaces, training.py: the history ends at the last completed round."""
    server = LaterAttackingServer(model.init_weights(0), RATE, 1)
    clients = make_clients(signing_keys, roster)
    history = training.train_secure(server, clients, make_samples(), 5)
    assert history.completed_rounds == 2
    assert len(history.losses) == 3
    assert server.round_no == 2
    assert same_weights(history.weights, server.weights)


# --- the property


def test_each_protected_round_is_within_the_rounding_bound_of_a_plain_round(
    signing_keys, roster
):
    """Interfaces, training: the tested property, both rounds from the same weights."""
    server = make_server()
    clients = make_clients(signing_keys, roster)
    for round_no in range(10):
        expected = training.plain_round(server.weights, RATE, make_samples())
        assert local.run_round(server, clients, round_no).completed
        server.apply_result()
        difference = training.max_difference(server.weights, expected)
        assert difference <= training.ROUNDING_BOUND + 1e-12, f"round {round_no}"


def test_after_20_rounds_the_protected_and_plain_weights_are_within_1e_5(runs):
    """Interfaces, training: the two runs drift apart only slowly."""
    secure, plain = runs
    assert secure.completed_rounds == plain.completed_rounds == 20
    assert training.max_difference(secure.weights, plain.weights) < 1e-5


def test_over_20_rounds_the_protected_and_plain_losses_agree(runs):
    """Interfaces, training: the protected protocol trains the same model."""
    secure, plain = runs
    assert len(secure.losses) == 21
    assert list(secure.losses) == pytest.approx(list(plain.losses), rel=0, abs=1e-6)


# --- max_difference


def test_max_difference_of_equal_weights_is_zero():
    """Interfaces, training.py: max_difference."""
    assert training.max_difference(model.init_weights(0), model.init_weights(0)) == 0.0


@pytest.mark.parametrize("part", [0, 1, 2, 3], ids=["W1", "b1", "W2", "b2"])
@pytest.mark.parametrize("change", [0.25, -0.25])
def test_max_difference_is_the_change_of_the_one_changed_element(part, change):
    """Interfaces, training.py: the largest absolute difference over all weights."""
    weights = model.init_weights(0)
    changed = copy_of(weights)
    changed[part].flat[-1] += change
    assert training.max_difference(weights, changed) == pytest.approx(0.25)


def test_max_difference_is_symmetric():
    """Interfaces, training.py: max_difference."""
    a = model.init_weights(0)
    b = model.init_weights(1)
    assert training.max_difference(a, b) == training.max_difference(b, a)
