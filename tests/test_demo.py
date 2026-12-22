"""The demonstration logic: demo.py (design specification, section 11).

run_scenario starts six real processes, so one set of keys is made for the whole module.
"""
import contextlib
import os
import secrets
import signal
import subprocess
import threading

import numpy as np
import pytest

from secagg import demo, enrol
from secagg.data import digit_image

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


def test_there_are_exactly_the_eight_documented_scenarios():
    """Design section 11: the rows of the table."""
    assert set(demo.SCENARIOS) == set(EXPECTED)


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


def test_render_image_draws_28_lines_of_28_characters():
    """Interface: the picture as text."""
    lines = demo.render_image(digit_image(3)).splitlines()
    assert len(lines) == 28
    assert all(len(line) == 28 and set(line) <= {"#", "."} for line in lines)


def test_render_image_marks_values_of_at_least_one_half():
    """Interface: '#' where the value is at least 0.5, in row order."""
    image = np.zeros((28, 28))
    image[0, 0] = 1.0
    image[0, 27] = 0.5
    image[1, 0] = 0.49
    image[2, 3] = 0.9
    image[27, 26] = 0.7
    expected = [["."] * 28 for _ in range(28)]
    for row, column in [(0, 0), (0, 27), (2, 3), (27, 26)]:
        expected[row][column] = "#"
    assert demo.render_image(image.ravel()).splitlines() == ["".join(row) for row in expected]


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
