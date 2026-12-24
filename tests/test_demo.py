"""The demonstration logic: demo.py (design specification, section 11).

run_scenario starts six real processes, so one set of keys is made for the whole module.
"""
import contextlib
import os
import secrets
import signal
import subprocess
import tempfile
import threading
import time

import numpy as np
import pytest

from secagg import demo, enrol, training
from secagg.data import default_sample, digit_image
from secagg.encoding import encode_update
from secagg.model import compute_update, init_weights

IDS = (1, 2, 3, 4, 5)

# name -> (attack, defence A, defence B)
ATTACK_SCENARIOS = {
    "attack": ("suppression", False, False),
    "attack-defence-a": ("suppression", True, False),
    "attack-defence-b": ("suppression", False, True),
    "attack-both": ("suppression", True, True),
    "lr-attack": ("learning_rate", False, False),
    "lr-attack-defence-a": ("learning_rate", True, False),
    "lr-attack-defence-b": ("learning_rate", False, True),
}

# name -> (completed, uploads, sum equals true sum, sum equals target update, attack works)
# With defence A off all masks cancel, so the sum is the sum of the encoded updates that the
# clients used (design sections 7 and 8), also when the server attacks.
EXPECTED = {
    "honest": (True, 5, True, None, False),
    "attack": (True, 5, True, True, True),
    "attack-defence-a": (True, 5, False, False, False),
    "attack-defence-b": (False, 0, None, None, False),
    "attack-both": (False, 0, None, None, False),
    "lr-attack": (True, 5, True, True, True),
    "lr-attack-defence-a": (True, 5, False, False, False),
    "lr-attack-defence-b": (False, 0, None, None, False),
}


@pytest.fixture(autouse=True)
def safe_environment(monkeypatch, tmp_path):
    """Child processes must not reach the real key directory or write bytecode."""
    monkeypatch.setenv("SECAGG_HOME", str(tmp_path / "unused-home"))
    monkeypatch.setenv("PYTHONDONTWRITEBYTECODE", "1")


@pytest.fixture(scope="module")
def keys(tmp_path_factory):
    """(home, passwords) of one set of keys."""
    home = tmp_path_factory.mktemp("demo") / "home"
    passwords = {i: secrets.token_urlsafe(16) for i in IDS}
    enrol.create_keys(home, passwords)
    return home, passwords


def child_processes(pattern):
    """Ids of the direct children of this process and of processes that name the pattern."""
    found = set()
    for args in (["pgrep", "-P", str(os.getpid())], ["pgrep", "-f", pattern]):
        output = subprocess.run(args, capture_output=True, text=True, timeout=10).stdout
        found.update(int(pid) for pid in output.split())
    return found


def test_there_are_exactly_the_documented_scenarios():
    """Design section 11 and interfaces: eight rows, two signed, eight with recovery, one 12d."""
    assert set(demo.SCENARIOS) == set(EXPECTED) | {"honest-signed", "attack-evidence"} | {
        "recovery", "recovery-one-missing", "recovery-two-missing", "recovery-three-missing",
        "recovery-lost-after-upload", "recovery-attack-defence-a", "recovery-attack-defence-b",
        "recovery-difference",
    } | {"same-model"}


def test_the_honest_scenario_has_no_attack():
    """Design section 11, row "honest, any, any"."""
    assert demo.SCENARIOS["honest"].attack is None


@pytest.mark.parametrize("name", ATTACK_SCENARIOS)
def test_a_scenario_has_the_documented_attack_and_defences(name):
    """Design section 11: the server and the two switches of each row."""
    scenario = demo.SCENARIOS[name]
    assert (scenario.attack, scenario.defence_a, scenario.defence_b) == ATTACK_SCENARIOS[name]


@pytest.mark.parametrize("name", EXPECTED)
def test_a_scenario_has_a_title(name):
    """Interface: each scenario has a title to print."""
    assert isinstance(demo.SCENARIOS[name].title, str)
    assert demo.SCENARIOS[name].title


@pytest.mark.parametrize("name", EXPECTED)
def test_a_scenario_gives_the_result_the_design_expects(keys, name):
    """Design section 11: the acceptance table, with six real processes."""
    home, passwords = keys
    completed, uploads, equals_true, equals_target, works = EXPECTED[name]
    result = demo.run_scenario(name, home, passwords, timeout=30.0)

    assert result.scenario == name
    assert result.completed is completed
    assert result.uploads == uploads
    assert result.sum_equals_true_sum is equals_true
    assert result.sum_equals_target_update is equals_target
    if works:
        assert result.reconstructed.shape == (784,)
        assert result.reconstruction_error < 1e-4
        assert np.abs(result.reconstructed - digit_image(1)).max() < 1e-4
    else:
        assert result.reconstruction_error is None


def test_the_attack_can_pick_another_target(keys):
    """Design section 10: the server picks the target."""
    home, passwords = keys
    result = demo.run_scenario("attack", home, passwords, target_id=3, timeout=30.0)
    assert result.sum_equals_target_update is True
    assert np.abs(result.reconstructed - digit_image(3)).max() < 1e-4


def test_a_scenario_with_several_local_steps(keys, monkeypatch):
    """Design section 11, --local-steps: the number reaches the server and the clients."""
    home, passwords = keys
    commands, updates = [], []
    run_processes, compare = demo.run_processes, demo.compare
    monkeypatch.setattr(demo, "run_processes", lambda arguments, *rest, **options: (
        commands.append(arguments), run_processes(arguments, *rest, **options))[1])
    monkeypatch.setattr(demo, "compare", lambda *arguments, **options: (
        updates.append(arguments[5][0]), compare(*arguments, **options))[1])
    result = demo.run_scenario("attack", home, passwords, target_id=3, local_steps=5, timeout=30.0)
    assert result.sum_equals_target_update is True
    assert np.abs(result.reconstructed - digit_image(3)).max() < 1e-4
    assert commands[0][commands[0].index("--local-steps") + 1] == "5"
    # The target got the honest model, so its process must have done five steps on it.
    expected = [
        encode_update(compute_update(
            *init_weights(0), 0.1, *default_sample(3), local_steps=steps))
        for steps in (5, 1)
    ]
    assert np.array_equal(updates[0][3], expected[0])
    assert not np.array_equal(updates[0][3], expected[1])


def test_the_echoed_lines_hold_no_password(keys):
    """DS-4: what the processes print is safe to show."""
    home, passwords = keys
    lines = []
    demo.run_scenario("honest", home, passwords, timeout=30.0, echo=lines.append)
    assert lines
    assert all(isinstance(line, str) for line in lines)
    assert not any(password in line for password in passwords.values() for line in lines)


def test_a_wrong_password_fails_without_hanging_or_leaving_processes(keys):
    """Design section 3: the client cannot start, and the others are cleaned up."""
    home, passwords = keys
    wrong = dict(passwords)
    wrong[3] = secrets.token_urlsafe(16)
    outcome = {}

    def target():
        try:
            outcome["result"] = demo.run_scenario("honest", home, wrong, timeout=15.0)
        except Exception as error:
            outcome["error"] = error

    thread = threading.Thread(target=target, daemon=True)
    try:
        thread.start()
        thread.join(45)
        assert not thread.is_alive(), "run_scenario hangs"
        assert "error" in outcome or outcome["result"].completed is False
        assert child_processes(str(home)) == set()
    finally:
        for pid in child_processes(str(home)):
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, signal.SIGKILL)


def test_an_unknown_scenario_name_is_refused(keys):
    """Interface: only the documented names exist."""
    home, passwords = keys
    with pytest.raises((ValueError, KeyError)):
        demo.run_scenario("no-such-scenario", home, passwords)


# --- run_training


@pytest.fixture(scope="module")
def training_run(keys, tmp_path_factory):
    """One run of three rounds, with a temporary directory of its own.

    A thread looks at the process list and at that directory while the run is going on,
    because the run removes its files before it returns.
    """
    home, passwords = keys
    temp = tmp_path_factory.mktemp("training-temp")
    environment = pytest.MonkeyPatch()
    environment.setenv("SECAGG_HOME", str(temp.parent / "unused-home"))
    environment.setenv("PYTHONDONTWRITEBYTECODE", "1")
    environment.setenv("TMPDIR", str(temp))
    environment.setattr(tempfile, "tempdir", None)  # forget the directory chosen earlier
    commands, update_files = set(), set()
    finished = threading.Event()

    def watch():
        while not finished.is_set():
            listing = subprocess.run(["ps", "-A", "-ww", "-o", "command="],
                                     capture_output=True, text=True, timeout=10)
            commands.update(listing.stdout.splitlines())
            update_files.update(path.name for path in temp.rglob("update-client*.npy"))
            time.sleep(0.02)

    watcher = threading.Thread(target=watch, daemon=True)
    try:
        watcher.start()
        result = demo.run_training(home, passwords, 3, timeout=60.0)
    finally:
        finished.set()
        watcher.join(15)
        environment.undo()
    return result, temp, commands, update_files


def test_run_training_completes_the_requested_rounds_in_both_runs(training_run):
    """Interfaces, training as real processes: TrainingResult."""
    result = training_run[0]
    assert isinstance(result, demo.TrainingResult)
    assert result.rounds_requested == 3
    assert result.secure.completed_rounds == 3
    assert result.plain.completed_rounds == 3
    assert len(result.secure.losses) == 4


def test_run_training_reports_the_difference_of_the_two_final_models(training_run):
    """Interfaces, training as real processes: difference."""
    result = training_run[0]
    assert result.difference == training.max_difference(
        result.secure.weights, result.plain.weights)
    assert result.difference < 1e-5


def test_run_training_checks_every_round_alone(training_run):
    """Design section 8: rounding explains the difference of each round."""
    check = training_run[0].check
    assert check.ok
    assert 0 < check.largest_error <= training.ROUNDING_BOUND + training.FLOAT_TOLERANCE
    assert 0 < check.largest_update < 16


def test_run_training_with_several_local_steps(keys):
    """Interfaces, local steps: the clients and the plain run do the same number."""
    home, passwords = keys
    result = demo.run_training(home, passwords, 2, local_steps=5, timeout=60.0)
    assert result.secure.completed_rounds == 2
    assert result.check.ok
    samples = {i: default_sample(i) for i in IDS}
    expected = training.train_plain(init_weights(0), 0.1, samples, 2, local_steps=5)
    one_step = training.train_plain(init_weights(0), 0.1, samples, 2)
    assert training.max_difference(result.plain.weights, expected.weights) == 0
    assert training.max_difference(result.secure.weights, expected.weights) < 1e-6
    assert training.max_difference(result.secure.weights, one_step.weights) > 1e-4


def test_run_training_trains_the_same_model_with_and_without_protection(training_run):
    """Interfaces, training: the losses of the two runs agree."""
    result = training_run[0]
    assert result.secure.losses[-1] < result.secure.losses[0]
    assert list(result.secure.losses) == pytest.approx(
        list(result.plain.losses), rel=0, abs=1e-6)


def test_run_training_starts_the_clients_without_the_dump_option(training_run, keys):
    """Interfaces, run_training: no unmasked update is written anywhere."""
    _, temp, commands, update_files = training_run
    # The key directory marks the clients of this run among all processes of the machine.
    clients = [command for command in commands
               if "run_client.py" in command and str(keys[0]) in command]
    servers = [command for command in commands
               if "run_server.py" in command and str(temp) in command]
    assert clients and not any("--dump" in command for command in clients)
    assert any("--dump" in command for command in servers)
    assert update_files == set()


def test_run_training_leaves_nothing_in_the_temporary_directory(training_run):
    """Interfaces, run_training: the temporary directory is removed."""
    temp = training_run[1]
    assert list(temp.iterdir()) == []


def test_run_training_with_a_wrong_password_raises_and_leaves_no_process(keys):
    """Interfaces, run_training: failures and cleanup are as for run_scenario."""
    home, passwords = keys
    wrong = dict(passwords)
    wrong[3] = secrets.token_urlsafe(16)
    try:
        with pytest.raises(demo.DemoError):
            demo.run_training(home, wrong, 3, timeout=20.0)
        assert child_processes(str(home)) == set()
    finally:
        for pid in child_processes(str(home)):
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, signal.SIGKILL)


# --- signed round messages (interfaces, keys on disk and scripts)

# name -> (attack, defence A, defence B, signed)
SIGNED_SCENARIOS = {
    "honest-signed": (None, True, True, True),
    "attack-evidence": ("suppression", True, True, True),
}


@pytest.fixture(scope="module")
def signed_keys(tmp_path_factory):
    """(home, passwords) of one set of keys with a server key."""
    home = tmp_path_factory.mktemp("demo-signed") / "home"
    passwords = {i: secrets.token_urlsafe(16) for i in (0, *IDS)}
    enrol.create_keys(home, passwords)
    return home, passwords


@pytest.mark.parametrize("name", EXPECTED)
def test_a_scenario_of_the_table_is_not_signed(name):
    """Interfaces, demo.py additions: Scenario.signed is False by default."""
    assert demo.SCENARIOS[name].signed is False


@pytest.mark.parametrize("name", SIGNED_SCENARIOS)
def test_a_signed_scenario_has_the_documented_attack_and_defences(name):
    """Interfaces, demo.py additions: the two signed scenarios."""
    scenario = demo.SCENARIOS[name]
    settings = (scenario.attack, scenario.defence_a, scenario.defence_b, scenario.signed)
    assert settings == SIGNED_SCENARIOS[name]
    assert scenario.title


def test_an_honest_signed_round_completes_and_leaves_no_evidence(signed_keys):
    """Interfaces, demo.py additions: honest-signed."""
    home, passwords = signed_keys
    result = demo.run_scenario("honest-signed", home, passwords, timeout=30.0)
    assert result.completed is True
    assert result.uploads == 5
    assert result.sum_equals_true_sum is True
    assert result.evidence_records == 0


def test_an_attacked_signed_round_stops_and_leaves_five_records(signed_keys):
    """Interfaces, demo.py additions: attack-evidence."""
    home, passwords = signed_keys
    result = demo.run_scenario("attack-evidence", home, passwords, timeout=30.0)
    assert result.completed is False
    assert result.uploads == 0
    assert result.evidence_records == 5


def test_an_unsigned_scenario_reports_no_number_of_records(signed_keys):
    """Interfaces, demo.py additions: evidence_records is None."""
    home, passwords = signed_keys
    result = demo.run_scenario("honest", home, passwords, timeout=30.0)
    assert result.evidence_records is None


@pytest.mark.parametrize("name", SIGNED_SCENARIOS)
def test_a_signed_scenario_without_the_server_password_is_a_value_error(signed_keys, name):
    """Interfaces, demo.py additions: passwords[0] is required."""
    home, passwords = signed_keys
    without = {i: passwords[i] for i in IDS}
    with pytest.raises(ValueError):
        demo.run_scenario(name, home, without, timeout=30.0)


def test_a_wrong_server_password_raises_and_leaves_no_process(signed_keys):
    """Interfaces, demo.py additions: the server cannot start, and the rest is cleaned up."""
    home, passwords = signed_keys
    wrong = dict(passwords)
    wrong[0] = secrets.token_urlsafe(16)
    try:
        with pytest.raises(demo.DemoError):
            demo.run_scenario("honest-signed", home, wrong, timeout=20.0)
        assert child_processes(str(home)) == set()
    finally:
        for pid in child_processes(str(home)):
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, signal.SIGKILL)
