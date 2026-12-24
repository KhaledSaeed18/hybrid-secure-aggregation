"""Several local training steps in one round (design specification, sections 2, 5 and 8 to 11).

The reference for an update is `reference_update`, a loop written here from the formula of
section 9. A client that ignores the number of steps would pass most tests of the attack and
the defences, so the tests compare what the clients really used with this loop.
"""
import sys
import warnings
from dataclasses import replace
from functools import partial

import numpy as np
import pytest

from secagg import demo, params, trace, training
from secagg.attack import (
    ATTACKED_POSITIONS,
    build_server,
    difference_of_sums,
    reconstruct_input,
    recover_target_update,
)
from secagg.client import Client
from secagg.data import default_sample
from secagg.encoding import add_mod, encode_update, to_signed
from secagg.errors import DemoError
from secagg.evidence import verify_evidence
from secagg.local import run_round
from secagg.model import compute_update, flatten, gradient, init_weights, loss, unflatten
from secagg.params import CLIP, SCALE, D
from secagg.results import as_expected, compare
from secagg.roundmsg import encode, parse
from secagg.scenarios import ROUND, SCENARIOS
from secagg.server import Server
from secagg.wire import MsgType
from secagg.cohort import Cohort

FIVE = Cohort(5)  # the default number of clients

IDS = (1, 2, 3, 4, 5)
RATE = 0.1
W1_AND_B1 = slice(0, 32 * 784 + 32)
SETTINGS = [(False, False), (True, False), (False, True), (True, True)]


def reference_update(weights, rate, x, label, steps):
    """The formula of section 9: u = -lr g(w), then u = u + (-lr g(w + u))."""
    w = flatten(*weights)
    u = -rate * flatten(*gradient(*weights, x, label))
    for _ in range(steps - 1):
        u = u + -rate * flatten(*gradient(*unflatten(w + u), x, label))
    return u


def reference_q(weights, client_id, steps, rate=RATE):
    return encode_update(reference_update(weights, rate, *default_sample(client_id), steps))


def grey_image(seed=1):
    """An input with all values between 0 and 1. The built-in digits have only 0 and 1."""
    return np.random.default_rng(seed).uniform(0.05, 0.95, 784)


@pytest.fixture
def make_clients(signing_keys, roster):
    """Build the five clients; samples may replace the built-in ones."""

    def build(defence_a=True, defence_b=True, samples=None, **options):
        samples = samples or {}
        return {
            i: Client(i, signing_keys[i], roster, samples.get(i, default_sample(i)),
                      defence_a=defence_a, defence_b=defence_b, **options)
            for i in IDS
        }

    return build


# --- the update


@pytest.mark.parametrize("rate", [0.0, 0.1, 1.0])
@pytest.mark.parametrize("client_id", IDS)
def test_one_step_has_the_bytes_of_the_plain_formula(client_id, rate):
    """Section 9: with one step nothing is different, to the last bit."""
    weights, (x, label) = init_weights(3), default_sample(client_id)
    expected = (-rate * flatten(*gradient(*weights, x, label))).tobytes()
    assert compute_update(*weights, rate, x, label).tobytes() == expected
    assert compute_update(*weights, rate, x, label, local_steps=1).tobytes() == expected


@pytest.mark.parametrize("steps", [2, 3, 10])
@pytest.mark.parametrize("client_id", IDS)
def test_several_steps_follow_the_reference_and_differ_from_one_step(client_id, steps):
    """Section 9: exactly equal after encoding."""
    weights = init_weights(3)
    u = compute_update(*weights, RATE, *default_sample(client_id), local_steps=steps)
    assert np.array_equal(encode_update(u), reference_q(weights, client_id, steps))
    assert not np.array_equal(encode_update(u), reference_q(weights, client_id, 1))
    assert not np.array_equal(encode_update(u), reference_q(weights, client_id, steps - 1))


def test_several_steps_equal_single_steps_done_one_after_the_other():
    """Section 9: the same training, up to float rounding."""
    start, (x, label) = init_weights(3), default_sample(2)
    weights = start
    for _ in range(4):
        weights = unflatten(flatten(*weights) + compute_update(*weights, RATE, x, label))
    u = compute_update(*start, RATE, x, label, local_steps=4)
    assert np.allclose(u, flatten(*weights) - flatten(*start), rtol=0, atol=1e-12)
    assert loss(*unflatten(flatten(*start) + u), x, label) < loss(*start, x, label)


def test_the_starting_weights_are_not_changed():
    """The client still needs the round message as it was received."""
    weights = init_weights(3)
    before = flatten(*weights)
    compute_update(*weights, RATE, *default_sample(1), local_steps=5)
    assert np.array_equal(flatten(*weights), before)


@pytest.mark.parametrize("steps", [0, -1])
def test_an_update_without_a_step_is_refused(steps):
    """Interfaces, local steps: ValueError below 1."""
    with pytest.raises(ValueError):
        compute_update(*init_weights(3), RATE, *default_sample(1), local_steps=steps)


# --- the limit and DS-15


def test_the_limits_of_the_number_of_steps():
    """Section 2: 1 by default, at most 10."""
    assert params.DEFAULT_LOCAL_STEPS == 1
    assert params.MAX_LOCAL_STEPS == 10


def test_the_bound_on_every_training_value_allows_51_steps_and_not_52():
    """Section 9: the calculation behind DS-15, with a margin at the chosen limit."""
    largest_float = int(sys.float_info.max)
    assert params.largest_training_value(51) < largest_float < params.largest_training_value(52)
    assert params.largest_training_value(params.MAX_LOCAL_STEPS) < 10**70


@pytest.mark.parametrize("x", [np.zeros(784), np.ones(784), grey_image()],
                         ids=["zeros", "ones", "grey"])
@pytest.mark.parametrize("signs", ["positive", "negative", "random"])
def test_ten_steps_from_weights_at_the_limit_stay_finite(signs, x):
    """DS-15: whether a client aborts never depends on its sample.

    These inputs stay far below the worst case. The test of the bound above covers that.
    """
    rng = np.random.default_rng(15)
    factor = {"positive": np.ones(D), "negative": -np.ones(D),
              "random": rng.choice([-1.0, 1.0], size=D)}[signs]
    weights = unflatten(params.WEIGHT_LIMIT * factor)
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        for label in range(10):
            u = compute_update(*weights, 1.0, x, label, local_steps=10)
            assert np.isfinite(u).all()
            assert encode_update(u).shape == (D,)


@pytest.mark.parametrize("steps", [0, 11, 2**32 - 1])
def test_clients_refuse_a_number_outside_the_limits_and_upload_nothing(make_clients, steps):
    """DS-1: the limit is built into the client. The abort depends on public data only."""
    clients = make_clients(False, False)
    server = Server(init_weights(3), RATE, expect_fingerprints=False, local_steps=steps)
    outcome = run_round(server, clients, 1)
    assert outcome.aborted_clients == set(IDS)
    assert outcome.uploads == {}
    assert all("local steps" in client.abort_reason for client in clients.values())


# --- whole rounds


@pytest.mark.parametrize("steps", [2, 10])
@pytest.mark.parametrize("defence_a, defence_b", SETTINGS)
def test_an_honest_round_sums_the_updates_of_all_steps(
    make_clients, defence_a, defence_b, steps
):
    """Section 11, honest server: each client did exactly the number of steps it was told."""
    weights = init_weights(4)
    server = Server(weights, RATE, expect_fingerprints=defence_b, local_steps=steps)
    clients = make_clients(defence_a, defence_b)
    outcome = run_round(server, clients, 1)
    assert outcome.completed is True
    for i in IDS:
        assert np.array_equal(clients[i].encoded_update, reference_q(weights, i, steps))
    expected = add_mod([reference_q(weights, i, steps) for i in IDS])
    assert np.array_equal(outcome.raw_sum, expected)
    # Not for every client: one step can fit a single image so well that the next adds nothing.
    differ = [not np.array_equal(clients[i].encoded_update, reference_q(weights, i, 1))
              for i in IDS]
    assert sum(differ) >= 3


@pytest.mark.parametrize("steps", [1, 10])
def test_the_sum_stays_exact_when_values_are_clipped(make_clients, steps):
    """Section 8: clipping costs accuracy, never the exactness of the sum."""
    W1, b1, W2, b2 = init_weights(4)
    server = Server((W1, b1, 60 * W2, b2), 1.0, local_steps=steps)
    clients = make_clients()
    outcome = run_round(server, clients, 1)
    assert outcome.completed is True
    assert np.array_equal(outcome.raw_sum, add_mod([c.encoded_update for c in clients.values()]))
    limit = int(CLIP) * SCALE
    assert any((np.abs(to_signed(c.encoded_update)) == limit).any() for c in clients.values())


# --- the two known attacks


@pytest.mark.parametrize("variant", ["suppression", "learning_rate"])
def test_every_message_of_an_attack_has_the_chosen_number_of_steps(variant):
    """Section 11: the attack differs from an honest round in one thing only."""
    server = build_server(init_weights(4), RATE, attack=variant, target_id=3, local_steps=7)
    server.start_round(1)
    assert [parse(server.round_message_for(i), 1, FIVE).local_steps for i in IDS] == [7] * 5


@pytest.mark.parametrize("steps", [2, 5, 10])
@pytest.mark.parametrize("target_id", IDS)
def test_suppression_still_works_without_a_defence(make_clients, target_id, steps):
    """Section 10: the others stay silent in every step, and the image can be rebuilt."""
    weights = init_weights(4)
    server = build_server(weights, RATE, attack="suppression", target_id=target_id,
                          expect_fingerprints=False, local_steps=steps)
    clients = make_clients(False, False)
    outcome = run_round(server, clients, 1)
    expected = reference_q(weights, target_id, steps)
    assert np.array_equal(outcome.raw_sum[ATTACKED_POSITIONS], expected[ATTACKED_POSITIONS])
    for i in set(IDS) - {target_id}:
        assert not clients[i].encoded_update[ATTACKED_POSITIONS].any()
        # b2 cannot be suppressed, and it shows that these clients did train.
        assert clients[i].encoded_update[-10:].any()
    rebuilt = reconstruct_input(recover_target_update(outcome.raw_sum), RATE)
    assert np.allclose(rebuilt, default_sample(target_id)[0], rtol=0, atol=1e-4)


@pytest.mark.parametrize("steps", [2, 10])
def test_the_learning_rate_variant_still_works_without_a_defence(make_clients, steps):
    """Section 10: a rate of 0 gives a zero update after any number of steps."""
    weights = init_weights(4)
    server = build_server(weights, RATE, attack="learning_rate", target_id=2,
                          expect_fingerprints=False, local_steps=steps)
    outcome = run_round(server, make_clients(False, False), 1)
    assert np.array_equal(outcome.raw_sum, reference_q(weights, 2, steps))


@pytest.mark.parametrize("variant", ["suppression", "learning_rate"])
@pytest.mark.parametrize("steps", [2, 10])
def test_each_defence_alone_and_both_still_stop_the_attacks(make_clients, variant, steps):
    """Section 11: the rows with a defence."""
    options = {"attack": variant, "target_id": 1, "local_steps": steps}
    clients = make_clients(True, False)
    server = build_server(init_weights(4), RATE, expect_fingerprints=False, **options)
    assert_sum_is_useless(run_round(server, clients, 1), clients, 1)
    clients = make_clients(False, True)
    server = build_server(init_weights(4), RATE, **options)
    assert_nobody_uploaded(run_round(server, clients, 1))
    clients = make_clients(True, True)
    server = build_server(init_weights(4), RATE, **options)
    assert_nobody_uploaded(run_round(server, clients, 1))


def assert_sum_is_useless(outcome, clients, target_id):
    """Defence A: everybody uploads, and the sum is neither the true one nor the target's."""
    assert outcome.completed is True and set(outcome.uploads) == set(IDS)
    assert not np.array_equal(
        outcome.raw_sum, add_mod([c.encoded_update for c in clients.values()]))
    target = clients[target_id].encoded_update
    assert np.sum(outcome.raw_sum[W1_AND_B1] == target[W1_AND_B1]) < 10


def assert_nobody_uploaded(outcome):
    """Defence B: every client stops first."""
    assert outcome.completed is False
    assert outcome.aborted_clients == set(IDS)
    assert outcome.uploads == {} and outcome.raw_sum is None


@pytest.mark.parametrize("clipped", [False, True])
def test_a_grey_image_is_rebuilt_unless_the_update_was_clipped(clipped):
    """Section 10: the two limits of the quotient, which the built-in digits do not show."""
    W1, b1, W2, b2 = init_weights(0)
    x = grey_image()
    rate, factor = (1.0, 60) if clipped else (RATE, 1)
    u = compute_update(W1, b1, factor * W2, b2, rate, x, 3, local_steps=5)
    assert (np.abs(u).max() > CLIP) == clipped
    error = np.abs(reconstruct_input(recover_target_update(encode_update(u)), rate) - x).max()
    assert error > 0.1 if clipped else error < 1e-4


# --- the attack with the number of steps alone


class StepServer(Server):
    """Same weights and learning rate for everyone, but only the target does further steps."""

    def __init__(self, target_id, steps, **options):
        weights = (np.zeros((32, 784)), np.ones(32), np.zeros((10, 32)), np.zeros(10))
        super().__init__(weights, RATE, local_steps=1, **options)
        self.target_id, self.target_steps = target_id, steps

    def round_message_for(self, client_id):
        message = self._honest_message(self.round_no)
        if client_id == self.target_id:
            message = replace(message, local_steps=self.target_steps)
        return encode(message, FIVE)


@pytest.mark.parametrize("steps", [2, 10])
@pytest.mark.parametrize("target_id", IDS)
def test_the_number_of_steps_alone_is_enough_for_an_attack(make_clients, target_id, steps):
    """Section 10: this is why the fingerprint covers the settings, not only the weights."""
    clients = make_clients(False, False)
    outcome = run_round(StepServer(target_id, steps, expect_fingerprints=False), clients, 1)
    assert outcome.completed is True
    target = clients[target_id].encoded_update
    assert np.array_equal(outcome.raw_sum[W1_AND_B1], target[W1_AND_B1])
    for i in set(IDS) - {target_id}:
        assert not clients[i].encoded_update[W1_AND_B1].any()
    rebuilt = reconstruct_input(recover_target_update(outcome.raw_sum), RATE)
    assert np.allclose(rebuilt, default_sample(target_id)[0], rtol=0, atol=1e-4)


@pytest.mark.parametrize("recovery", [False, True])
@pytest.mark.parametrize("steps", [2, 10])
def test_defence_a_alone_hides_the_sum_from_the_step_attack(make_clients, steps, recovery):
    """Section 11, step-number attack with A."""
    clients = make_clients(True, False, recovery=recovery)
    server = StepServer(2, steps, expect_fingerprints=False, recovery=recovery)
    assert_sum_is_useless(run_round(server, clients, 1), clients, 2)


@pytest.mark.parametrize("recovery", [False, True])
@pytest.mark.parametrize("defence_a", [False, True])
def test_defence_b_stops_the_step_attack_before_any_upload(make_clients, defence_a, recovery):
    """Section 11, step-number attack with B."""
    clients = make_clients(defence_a, True, recovery=recovery)
    server = StepServer(2, 2, recovery=recovery, expect_defence_a=defence_a)
    assert_nobody_uploaded(run_round(server, clients, 1))


def test_the_step_attack_leaves_evidence_when_messages_are_signed(
    make_clients, outsider_key, roster
):
    """Section 12a: two signed messages that differ in the number of steps only."""
    clients = make_clients(server_key=outsider_key.public_key())
    assert_nobody_uploaded(run_round(StepServer(2, 2, signing_key=outsider_key), clients, 1))
    for client in clients.values():
        assert verify_evidence(client.evidence, outsider_key.public_key(), roster)


# --- with the other extensions


def test_an_honest_signed_round_with_several_steps_leaves_no_evidence(
    make_clients, outsider_key
):
    """Section 12a."""
    clients = make_clients(server_key=outsider_key.public_key())
    server = Server(init_weights(4), RATE, signing_key=outsider_key, local_steps=5)
    outcome = run_round(server, clients, 1)
    assert outcome.completed is True
    assert np.array_equal(
        outcome.raw_sum, add_mod([reference_q(init_weights(4), i, 5) for i in IDS]))
    assert all(client.evidence is None for client in clients.values())


@pytest.mark.parametrize("missing", [(), (3,), (2, 5)])
def test_recovery_with_several_steps_gives_the_sum_of_the_survivors(make_clients, missing):
    """Section 12b."""
    server = Server(init_weights(4), RATE, recovery=True, local_steps=5)
    outcome = run_round(server, make_clients(recovery=True), 1,
                        dropouts=dict.fromkeys(missing, MsgType.MASKED_UPDATE))
    assert outcome.completed is True
    survivors = [i for i in IDS if i not in missing]
    assert np.array_equal(
        outcome.raw_sum, add_mod([reference_q(init_weights(4), i, 5) for i in survivors]))


def test_the_difference_of_two_sums_is_still_one_update(make_clients):
    """Section 12b, a stated limit: it does not depend on the number of steps."""
    server = build_server(init_weights(4), RATE, attack="difference", target_id=4, local_steps=5)
    clients = make_clients(recovery=True)
    sums = []
    for round_no in (0, 1):
        sums.append(run_round(server, clients, round_no).raw_sum)
        server.apply_result()
    assert np.array_equal(difference_of_sums(*sums), reference_q(init_weights(4), 4, 5))


# --- the comparison with unprotected training


def samples():
    return {i: default_sample(i) for i in IDS}


def protected_models(client_steps, rounds=6, seed=0, rate=RATE):
    """The models of a protected training, without masks, which cancel anyway.

    client_steps(round, client id) gives the number of steps that a client really does.
    """
    models = [init_weights(seed)]
    for r in range(rounds):
        raw_sum = add_mod([reference_q(models[-1], i, client_steps(r, i), rate) for i in IDS])
        models += training.weights_from_sums(models[-1], [raw_sum], [len(IDS)])
    return models


def test_plain_round_does_the_given_number_of_steps():
    """Interfaces, training.py: the comparison run trains as the clients do."""
    weights = init_weights(0)
    updates = [reference_update(weights, RATE, *default_sample(i), 5) for i in IDS]
    expected = flatten(*weights) + np.mean(updates, axis=0)
    result = flatten(*training.plain_round(weights, RATE, samples(), local_steps=5))
    assert np.allclose(result, expected, rtol=0, atol=1e-14)
    one_step = flatten(*training.plain_round(weights, RATE, samples()))
    assert np.abs(result - one_step).max() > 1e-4


def test_train_plain_passes_the_number_of_steps_on():
    """Interfaces, training.py: train_plain repeats plain_round."""
    first = training.plain_round(init_weights(0), RATE, samples(), local_steps=5)
    second = training.plain_round(first, RATE, samples(), local_steps=5)
    history = training.train_plain(init_weights(0), RATE, samples(), 2, local_steps=5)
    assert np.array_equal(flatten(*history.weights), flatten(*second))


@pytest.mark.parametrize("steps", [1, 10])
def test_the_check_passes_an_honest_training(make_clients, steps):
    """Section 8: rounding explains every single round, with real clients and masks."""
    server = Server(init_weights(0), RATE, local_steps=steps)
    clients = make_clients()
    models = [server.weights]
    for round_no in range(4):
        assert run_round(server, clients, round_no).completed
        server.apply_result()
        models.append(server.weights)
    check = training.check_rounds(models, RATE, samples(), local_steps=steps)
    assert check.ok is True
    assert 0 < check.largest_error <= training.ROUNDING_BOUND + training.FLOAT_TOLERANCE
    assert 0 < check.largest_update < CLIP


@pytest.mark.parametrize("client_steps", [
    lambda r, i: 4 if i == 3 else 5,             # one client does one step less
    lambda r, i: 1,                              # every client ignores the number
    lambda r, i: 4 if (r, i) == (3, 5) else 5,   # only one round in the middle is wrong
], ids=["one-client", "all-clients", "one-round"])
def test_the_check_fails_a_wrong_number_of_steps(client_steps):
    """Section 8: the check would be worth nothing if it could not fail."""
    models = protected_models(client_steps)
    assert not training.check_rounds(models, RATE, samples(), local_steps=5).ok
    correct = protected_models(lambda r, i: 5)
    assert training.check_rounds(correct, RATE, samples(), local_steps=5).ok


def test_the_check_fails_a_clipped_round_and_shows_why():
    """Section 8: the largest update is then above C."""
    models = protected_models(lambda r, i: 1, rate=1.0)
    check = training.check_rounds(models, 1.0, samples())
    assert not check.ok
    assert check.largest_update > CLIP


@pytest.mark.parametrize("count", [0, 1])
def test_the_check_of_no_round_finds_nothing(count):
    """Interfaces, local steps: the caller reports missing rounds."""
    check = training.check_rounds([init_weights(0)] * count, RATE, samples())
    assert (check.largest_error, check.largest_update, check.ok) == (0.0, 0.0, True)


# --- the limits of the demonstration functions


@pytest.mark.parametrize("steps", [0, 11])
def test_the_demonstration_refuses_a_number_that_no_client_accepts(tmp_path, steps):
    """Interfaces, local steps: ValueError before any process starts."""
    passwords = dict.fromkeys(IDS, "unused")
    with pytest.raises(ValueError, match="local steps"):
        demo.run_scenario("honest", tmp_path, passwords, local_steps=steps)
    with pytest.raises(ValueError, match="local steps"):
        demo.run_training(tmp_path, passwords, 1, local_steps=steps)


def test_a_server_refuses_a_number_that_does_not_fit_the_message():
    """Interfaces, local steps: at the start, not in the middle of a round."""
    for steps in (-1, 2**32, 1.0):
        with pytest.raises(ValueError):
            Server(init_weights(0), RATE, local_steps=steps)


@pytest.mark.parametrize("steps", [1, 10])
def test_the_demonstration_accepts_both_ends_of_the_range(tmp_path, monkeypatch, steps, roster):
    """Interfaces, local steps: 1 and 10 get as far as the server's command line."""
    roster.save(tmp_path / "roster.json")  # the number of clients comes from it (DS-28)
    commands = []

    def stop(arguments, *rest, **options):
        commands.append(arguments)
        raise DemoError("no process is needed here")

    monkeypatch.setattr(demo, "run_processes", stop)
    passwords = dict.fromkeys(IDS, "unused")
    with pytest.raises(DemoError):
        demo.run_scenario("honest", tmp_path, passwords, local_steps=steps)
    with pytest.raises(DemoError):
        demo.run_training(tmp_path, passwords, 1, local_steps=steps)
    assert [c[c.index("--local-steps") + 1] for c in commands] == [str(steps)] * 2


@pytest.mark.parametrize("name", SCENARIOS)
def test_every_scenario_ends_as_expected_with_ten_steps(monkeypatch, name):
    """Sections 11 to 12b: signed messages and recovery included, in one process."""
    monkeypatch.setattr(trace, "build_server", partial(trace.build_server, local_steps=10))
    playback = trace.play_scenario(name, target_id=2)
    messages = [parse(body, ROUND + SCENARIOS[name].rounds - 1, FIVE)
                for body in playback.round_messages.values()]
    assert [message.local_steps for message in messages] == [10] * 5
    outcome = playback.outcome
    survivors = outcome.survivors if SCENARIOS[name].recovery else None
    result = compare(name, 2, len(outcome.uploads), survivors, playback.sums, playback.updates,
                     FIVE, local_steps=10)
    result.evidence_records = playback.evidence
    assert as_expected(result, 2)
