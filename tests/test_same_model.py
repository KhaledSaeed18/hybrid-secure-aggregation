"""The same rigged model for everyone: a limit of both defences (design section 12d).

The server sends one model to every client, so neither defence sees anything. The tests show
that the round is an honest one in every respect the clients can check, and that the server
still rebuilds the images, and with them the updates, of the clients that are alone in a bin.
"""
import secrets
import statistics
import subprocess
import sys
from pathlib import Path
from dataclasses import replace
from functools import partial

import numpy as np
import pytest

from secagg import enrol, replay as replay_module, trace
from secagg.attack import (
    SAME_MODEL,
    SAME_MODEL_SEED,
    SameModelServer,
    bin_thresholds,
    build_server,
    client_bin,
    rebuild_images,
    same_model_weights,
)
from secagg.cohort import Cohort
from secagg.data import default_sample
from secagg.demo import run_scenario
from secagg.encoding import add_mod, decode_sum, encode_update
from secagg.model import compute_update, forward, gradient, init_weights
from secagg.params import N_HIDDEN, N_IN, N_OUT
from secagg.results import MAX_RECONSTRUCTION_ERROR, as_expected, compare, expected_images
from secagg.roundmsg import RoundMessage, encode, parse
from secagg.scenarios import ALL_SIZES, LEARNING_RATE, RECOVERY_SIZES, SCENARIOS

NAME = "same-model"
SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
FIRST_B1 = N_HIDDEN * N_IN
# With the published seed 0 the clients 3 and 5 share bin 8; everyone else is alone.
LONE_CLIENTS = {3: (1, 2, 3), 4: (1, 2, 3, 4), 5: (1, 2, 4), 6: (1, 2, 4, 6), 7: (1, 2, 4, 6, 7)}


@pytest.fixture(autouse=True)
def shared_keys(monkeypatch, all_signing_keys, outsider_key):
    """The scenarios take their keys from here instead of making new ones."""
    keys = {0: outsider_key, **all_signing_keys}
    monkeypatch.setattr(trace, "generate_signing_keys", lambda ids: {i: keys[i] for i in ids})


def run(cohort, name=NAME, target=1, local_steps=1):
    """Play a scenario in this process and judge it as the demonstration does."""
    playback = trace.play_scenario_with(cohort, name, target_id=target)
    outcome = playback.outcome
    survivors = outcome.survivors if SCENARIOS[name].recovery else None
    result = compare(name, target, len(outcome.uploads), survivors, playback.sums,
                     playback.updates, cohort, local_steps=local_steps)
    result.evidence_records = playback.evidence
    return playback, result


def samples(n):
    return {i: default_sample(i) for i in Cohort(n).ids}


# --- the rigged model


def test_the_model_has_the_values_of_the_design():
    W1, b1, W2, b2 = same_model_weights()
    w = np.random.default_rng(SAME_MODEL_SEED).standard_normal(N_IN) / np.sqrt(0.25 * N_IN)
    assert W1.shape == (N_HIDDEN, N_IN) and (W1 == w).all()
    normal = statistics.NormalDist()
    assert list(-b1) == [normal.inv_cdf((k + 1) / 33) for k in range(N_HIDDEN)]
    assert (bin_thresholds() == -b1).all() and (np.diff(-b1) > 0).all()
    assert W2.shape == (N_OUT, N_HIDDEN) and (W2 == np.linspace(-1, 1, N_OUT)[:, None]).all()
    assert (b2 == 0).all()


def test_another_seed_gives_another_projection():
    assert not (same_model_weights(1)[0] == same_model_weights(0)[0]).all()


@pytest.mark.parametrize("n", ALL_SIZES)
@pytest.mark.parametrize("steps", [1, 10])
def test_the_rigged_message_passes_every_check_of_a_client(n, steps):
    cohort = Cohort(n)
    message = RoundMessage(0, LEARNING_RATE, *same_model_weights(), local_steps=steps)
    parsed = parse(encode(message, cohort), 0, cohort)
    for got, sent in zip((parsed.W1, parsed.b1, parsed.W2, parsed.b2), same_model_weights()):
        assert (got == sent).all()


@pytest.mark.parametrize("client_id", range(1, 8))
def test_identical_rows_give_bit_identical_products(client_id):
    """The rule that an empty bin is exactly zero rests on this (section 12d)."""
    W1, b1, W2, b2 = same_model_weights()
    x, label = default_sample(client_id)
    z1, _, _, p = forward(W1, b1, W2, b2, x)
    assert len(set((W1 @ x).tolist())) == 1
    d2 = p.copy()
    d2[label] -= 1.0
    assert len(set((W2.T @ d2).tolist())) == 1
    gb1 = gradient(W1, b1, W2, b2, x, label)[1]
    assert len(set(gb1[z1 > 0].tolist())) <= 1 and (gb1[z1 <= 0] == 0).all()


@pytest.mark.parametrize("client_id", range(1, 8))
def test_the_bin_of_a_client_is_the_number_of_its_active_units_minus_one(client_id):
    x, label = default_sample(client_id)
    z1 = forward(*same_model_weights(), x)[0]
    active = int(np.count_nonzero(z1 > 0))
    assert client_bin(x) == active - 1
    assert (z1[:active] > 0).all() and (z1[active:] <= 0).all()  # the units 0 to bin


def test_the_published_seed_gives_the_bins_of_the_design():
    assert [client_bin(default_sample(i)[0]) for i in range(1, 8)] == [0, 5, 8, 4, 8, 7, 26]


def test_a_tie_with_a_threshold_leaves_the_unit_off():
    W1, b1, _, _ = same_model_weights()
    w, c = W1[0], -b1
    k = 10
    for i in np.flatnonzero(w):
        x = np.zeros(N_IN)
        x[i] = c[k] / w[i]
        if (W1 @ x)[0] == c[k]:
            break
    else:
        pytest.fail("no pixel gives an exact tie")
    assert client_bin(x) == k - 1
    assert forward(*same_model_weights(), x)[0][k] == 0


def test_an_image_below_the_first_threshold_has_no_bin():
    W1 = same_model_weights()[0]
    x = np.where(W1[0] < 0, 1.0, 0.0)  # every inked pixel lowers w·x
    assert client_bin(x) == -1


# --- the server


def test_the_server_sends_the_same_bytes_to_every_client():
    cohort = Cohort(5)
    server = SameModelServer(init_weights(0), LEARNING_RATE, 3, cohort=cohort)
    server.round_no = 0
    messages = {server.round_message_for(i) for i in cohort.ids}
    assert len(messages) == 1
    parsed = parse(messages.pop(), 0, cohort)
    assert (parsed.W1 == same_model_weights()[0]).all()
    assert parsed.learning_rate == LEARNING_RATE and parsed.local_steps == 1


def test_the_server_ignores_its_weights_and_keeps_the_honest_settings():
    cohort = Cohort(4)
    one = SameModelServer(init_weights(0), LEARNING_RATE, 1, cohort=cohort, local_steps=7)
    two = SameModelServer(init_weights(9), LEARNING_RATE, 2, cohort=cohort, local_steps=7)
    one.round_no = two.round_no = 0
    assert one.round_message_for(1) == two.round_message_for(4)
    assert parse(one.round_message_for(1), 0, cohort).local_steps == 7


def test_build_server_knows_the_attack_and_checks_the_target():
    cohort = Cohort(6)
    server = build_server(init_weights(0), LEARNING_RATE, attack=SAME_MODEL, target_id=6,
                          recovery=True, cohort=cohort)
    assert isinstance(server, SameModelServer) and server.recovery
    with pytest.raises(ValueError):
        build_server(init_weights(0), LEARNING_RATE, attack=SAME_MODEL, target_id=7,
                     cohort=cohort)


def test_the_top_bin_gives_its_image_back():
    """A client above the last threshold has every unit on; its image is the last row alone."""
    model = same_model_weights()
    x = np.where(model[0][0] > 0, 1.0, 0.0)  # ink wherever it raises w·x
    assert client_bin(x) == N_HIDDEN - 1
    update = decode_sum(encode_update(compute_update(*model, LEARNING_RATE, x, 3)))
    images = rebuild_images(update, LEARNING_RATE)
    assert set(images) == {N_HIDDEN - 1}
    assert np.abs(images[N_HIDDEN - 1] - x).max() == 0.0


def test_a_missing_client_does_not_break_the_expectation():
    playback, _ = run(Cohort(5))
    updates = {i: u for i, u in playback.updates[-1].items() if i != 4}
    assert expected_images(updates, Cohort(5)) == (1, 2)


def test_a_signed_round_with_evidence_is_not_the_expected_result(monkeypatch):
    monkeypatch.setitem(SCENARIOS, "same-model-signed", replace(SCENARIOS[NAME], signed=True))
    _, result = run(Cohort(5), "same-model-signed")
    assert as_expected(result)
    assert not as_expected(replace(result, evidence_records=1))


def test_rebuilding_with_a_learning_rate_of_zero_is_refused():
    with pytest.raises(ValueError):
        rebuild_images(np.zeros(25_450), 0.0)


# --- whole rounds


@pytest.mark.parametrize("n", ALL_SIZES)
def test_every_target_of_every_size_gives_the_stated_limit(n):
    """Both defences on: all upload, the sum is true, and the lone clients' images come out."""
    for target in Cohort(n).ids:
        playback, result = run(Cohort(n), target=target)
        assert as_expected(result, target), (n, target, result)
        assert result.completed and result.uploads == n and result.sum_equals_true_sum
        assert result.sum_equals_target_update is None
        assert result.images_rebuilt == result.images_expected == LONE_CLIENTS[n]
        assert playback.round_messages and len(set(playback.round_messages.values())) == 1


@pytest.mark.parametrize("n", ALL_SIZES)
def test_a_lone_target_is_shown_exactly_and_a_shared_one_as_a_mixture(n):
    for target in Cohort(n).ids:
        _, result = run(Cohort(n), target=target)
        if target in LONE_CLIENTS[n]:
            assert result.reconstruction_error == 0.0
        else:  # clients 3 and 5 share their bin
            assert result.reconstruction_error > MAX_RECONSTRUCTION_ERROR


@pytest.mark.parametrize("n", ALL_SIZES)
def test_signed_messages_leave_no_evidence(n, monkeypatch):
    monkeypatch.setitem(SCENARIOS, "same-model-signed", replace(SCENARIOS[NAME], signed=True))
    _, result = run(Cohort(n), "same-model-signed")
    assert result.evidence_records == 0
    assert as_expected(result) and result.images_rebuilt == LONE_CLIENTS[n]


@pytest.mark.parametrize("n", RECOVERY_SIZES)
def test_recovery_changes_nothing(n, monkeypatch):
    monkeypatch.setitem(SCENARIOS, "same-model-recovery",
                        replace(SCENARIOS[NAME], recovery=True, sizes=RECOVERY_SIZES))
    _, result = run(Cohort(n), "same-model-recovery")
    assert result.survivors == Cohort(n).ids
    assert as_expected(result) and result.images_rebuilt == LONE_CLIENTS[n]


@pytest.mark.parametrize("n", ALL_SIZES)
def test_bins_without_a_client_are_exactly_zero(n):
    playback, _ = run(Cohort(n))
    images = rebuild_images(decode_sum(playback.sums[-1]), LEARNING_RATE)
    assert set(images) == {client_bin(x) for x, _ in samples(n).values()}


def test_the_server_recomputes_the_whole_update_of_a_lone_client():
    """Section 12d: from the image and its bin the server gets the label, then the update."""
    playback, _ = run(Cohort(5))
    update = decode_sum(playback.sums[-1])
    images = rebuild_images(update, LEARNING_RATE)
    gb1 = -update[FIRST_B1:FIRST_B1 + N_HIDDEN] / LEARNING_RATE
    v = np.linspace(-1, 1, N_OUT)
    model = same_model_weights()
    for client_id in LONE_CLIENTS[5]:
        j = client_bin(default_sample(client_id)[0])
        x = np.rint(images[j])  # the digits are 0 and 1, so rounding removes the encoding error
        g = gb1[j] - (gb1[j + 1] if j + 1 < N_HIDDEN else 0.0)
        p = forward(*model, x)[3]
        label = int(np.argmin(np.abs(v - (v @ p - g))))
        assert label == default_sample(client_id)[1]
        mine = encode_update(compute_update(*model, LEARNING_RATE, x, label))
        assert (mine == playback.updates[-1][client_id]).all()


def test_ten_local_steps_complete_and_the_images_are_not_checked(monkeypatch):
    monkeypatch.setattr(trace, "build_server", partial(trace.build_server, local_steps=10))
    _, result = run(Cohort(5), local_steps=10)
    assert result.images_expected is None and result.images_rebuilt is not None
    assert result.completed and result.sum_equals_true_sum and as_expected(result)


def test_without_the_number_of_steps_the_comparison_is_refused():
    playback = trace.play_scenario_with(Cohort(5), NAME)
    with pytest.raises(TypeError):
        compare(NAME, 1, 5, None, playback.sums, playback.updates, Cohort(5))


def test_a_wrong_sum_is_not_the_expected_result():
    playback, result = run(Cohort(5))
    sums = [add_mod([playback.sums[-1], np.ones_like(playback.sums[-1])])]
    wrong = compare(NAME, 1, 5, None, sums, playback.updates, Cohort(5), local_steps=1)
    assert wrong.sum_equals_true_sum is False and not as_expected(wrong)


def test_a_missing_image_is_not_the_expected_result():
    _, result = run(Cohort(5))
    assert not as_expected(replace(result, images_rebuilt=(1, 2)))
    assert not as_expected(replace(result, uploads=4))
    assert not as_expected(replace(result, completed=False))


# --- who should be rebuilt


def test_a_client_whose_update_is_zero_does_not_count_when_deciding_who_is_alone():
    playback, _ = run(Cohort(5))
    updates = dict(playback.updates[-1])
    assert expected_images(updates, Cohort(5)) == (1, 2, 4)
    updates[5] = updates[5].copy()
    updates[5][FIRST_B1] = 0  # as if its share of d1 had rounded to zero
    assert expected_images(updates, Cohort(5)) == (1, 2, 3, 4)


# --- what the page and the demonstration show


def test_the_page_answer_for_a_lone_and_a_shared_target():
    lone = replay_module.replay(NAME, 2)
    shared = replay_module.replay(NAME, 3)
    for answer in (lone, shared):
        assert answer["result"]["as_expected"] is True
        assert list(answer["result"]["images_rebuilt"]) == [1, 2, 4]
        assert list(answer["result"]["images_expected"]) == [1, 2, 4]  # checked: one step
        assert answer["scenario"]["group"] == "A limit of both defences"
        assert not any(client["rigged"] for client in answer["clients"])
        assert {pair["state"] for pair in answer["pairs"]} == {"cancel"}
        notes = [step["note"] for step in answer["steps"] if step["message"] == "ROUND_MSG"]
        assert notes and all("same model" in note for note in notes)
    assert "3 of the 5" in lone["conclusion"] and "Client 2's image is among them" in lone[
        "conclusion"]
    assert "mixture" in shared["conclusion"]
    assert np.abs(np.array(lone["rebuilt"]) - default_sample(2)[0]).max() == 0.0


@pytest.fixture(scope="module")
def keys(tmp_path_factory):
    """(home, passwords) of one set of keys for five clients."""
    home = tmp_path_factory.mktemp("same-model") / "home"
    passwords = {i: secrets.token_urlsafe(16) for i in range(1, 6)}
    enrol.create_keys(home, passwords)
    return home, passwords


def test_the_scenario_with_real_processes(keys):
    home, passwords = keys
    result = run_scenario(NAME, home, passwords, target_id=4, timeout=30.0)
    assert as_expected(result, 4)
    assert result.images_rebuilt == result.images_expected == (1, 2, 4)
    assert result.reconstruction_error == 0.0


def test_the_scenario_with_real_processes_and_several_steps(keys):
    """The number of steps reaches the comparison: with five, the images are not checked."""
    home, passwords = keys
    result = run_scenario(NAME, home, passwords, target_id=2, local_steps=5, timeout=30.0)
    assert as_expected(result, 2) and result.images_expected is None
    assert result.images_rebuilt is not None and result.sum_equals_true_sum


@pytest.mark.parametrize("target, label",
                         [(2, "client 2's bin"), (3, "client 3's bin, a mixture")])
def test_run_demo_prints_the_limit_and_the_images(keys, tmp_path, target, label):
    home, passwords = keys
    args = [sys.executable, str(SCRIPTS / "run_demo.py"), "--home", str(home),
            "--scenario", NAME, "--target", str(target)]
    answer = subprocess.run(args, input="".join(passwords[i] + "\n" for i in range(1, 6)),
                            capture_output=True, text=True, timeout=90, cwd=tmp_path)
    assert answer.returncode == 0, answer.stdout + answer.stderr
    lines = answer.stdout.splitlines()
    assert "  Server sent:                  the same rigged model to all 5 clients" in lines
    assert "  Images rebuilt:               clients 1, 2, 4 (expected 1, 2, 4)" in lines
    assert "  As the design expects:        limit shown" in lines
    heading = [line.strip() for line in lines if line.strip().startswith(f"client {target}'s bin")]
    assert heading and heading[0].split("  ")[0] == label.strip()

