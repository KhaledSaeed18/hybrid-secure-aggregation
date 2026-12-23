"""The demonstration: one server and five clients as real processes (design section 11).

run_scenario starts six processes, lets them run one scenario, and compares the numbers they
wrote to a temporary directory. Those files stand in for the test-only hook of section 8.

run_training uses the same six processes for several rounds. There only the server writes
its sums, so no unmasked update reaches the disk.
"""

import contextlib
import pathlib
import sys
import time
from dataclasses import dataclass

import numpy as np

from secagg.attack import (
    ATTACKED_POSITIONS,
    DIFFERENCE,
    difference_of_sums,
    reconstruct_input,
    recover_target_update,
)
from secagg.data import default_sample
from secagg.encoding import add_mod
from secagg.enrol import load_roster, load_server_public_key
from secagg.errors import DemoError, ProtocolError
from secagg.evidence import parse_evidence, verify_evidence
from secagg.handover import evidence_file_name, last_round, sum_file_name, update_file_name
from secagg.model import init_weights
from secagg.params import CLIENT_IDS, N_CLIENTS, SERVER_ID, THRESHOLD
from secagg.processes import run_processes, temporary_directory
from secagg.scenarios import LEARNING_RATE, ROUND, SCENARIOS, Scenario
from secagg.training import TrainingHistory, history_from_sums, max_difference, train_plain

# The rebuilt pixels differ from the real ones only by the rounding of the fixed-point
# encoding (section 8). One percent of the pixel range [0, 1] is far above that.
MAX_RECONSTRUCTION_ERROR = 0.01


@dataclass
class ScenarioResult:
    """What one scenario produced."""

    scenario: str
    completed: bool
    uploads: int  # how many masked updates the server received
    sum_equals_true_sum: bool | None = None  # None when there is no sum
    sum_equals_target_update: bool | None = None  # None when there is no sum or no attack
    reconstruction_error: float | None = None  # largest pixel error; None unless it worked
    reconstructed: np.ndarray | None = None  # the rebuilt 784 values, when available
    evidence_records: int | None = None  # valid records written; None if not signed
    survivors: tuple[int, ...] | None = None  # updates in the sum; None without recovery or sum


@dataclass(frozen=True)
class TrainingResult:
    """A protected training run next to the same training without protection."""

    secure: TrainingHistory  # from the sums the server process produced
    plain: TrainingHistory   # federated averaging, same starting weights and samples
    difference: float        # max_difference of the two final weights
    rounds_requested: int


def run_scenario(
    name: str,
    home,
    passwords: dict[int, str],
    *,
    target_id: int = 1,
    python: str = sys.executable,
    timeout: float = 60.0,
    echo=None,
) -> ScenarioResult:
    """Run one scenario with six processes and compare the numbers they wrote.

    Raises DemoError if a process fails or the run takes longer than `timeout`. The processes
    are stopped and the temporary directory is deleted on a normal end, on every exception
    and on Ctrl-C. SIGTERM and SIGHUP are covered only if the caller turns them into an
    exception, as run_demo.py does. SIGKILL cannot be handled, so it leaves both behind.
    """
    if name not in SCENARIOS:
        raise ValueError("unknown scenario")
    if target_id not in CLIENT_IDS:
        raise ValueError("target id must be 1 to 5")
    _check_passwords(passwords)
    scenario = SCENARIOS[name]
    if scenario.signed and SERVER_ID not in passwords:
        raise ValueError("a signed scenario also needs the server's password")
    deadline = time.monotonic() + timeout

    with temporary_directory() as dump:
        server_lines = run_processes(
            _server_arguments(scenario, target_id, home, dump),
            _client_options(scenario, dump),
            home, passwords, python, deadline, echo,
            server_password=passwords[SERVER_ID] if scenario.signed else None,
        )
        uploads, survivors = last_round(server_lines)
        if uploads is None:
            raise DemoError("the server ended without a result")
        result = _compare(name, target_id, uploads, survivors, pathlib.Path(dump))
        if scenario.signed:
            result.evidence_records = _count_evidence(pathlib.Path(dump), home)
        return result


def run_training(
    home,
    passwords: dict[int, str],
    rounds: int,
    *,
    learning_rate: float = LEARNING_RATE,
    seed: int = 0,
    python: str = sys.executable,
    timeout: float | None = None,
    echo=None,
) -> TrainingResult:
    """Train over several rounds with six processes and compare with plain averaging.

    The server is honest and both defences are on. Errors and cleaning up are as for
    run_scenario.
    """
    if rounds < 1:
        raise ValueError("rounds must be at least 1")
    _check_passwords(passwords)
    if timeout is None:
        timeout = 30 + 3 * rounds  # starting the processes, then a generous time per round
    deadline = time.monotonic() + timeout
    weights = init_weights(seed)  # the server process starts from the same seed

    with temporary_directory() as dump:
        server_arguments = [
            "--port", "0", "--rounds", str(rounds), "--seed", str(seed),
            # With "=", because argparse takes a separate value like -1e-05 for an option.
            f"--learning-rate={learning_rate}", "--dump", dump,
        ]
        # No options for the clients: both defences are on by default, and without --dump
        # no unmasked update is written anywhere.
        run_processes(server_arguments, {}, home, passwords, python, deadline, echo)
        raw_sums = _load_sums(pathlib.Path(dump), rounds)

    samples = {client_id: default_sample(client_id) for client_id in CLIENT_IDS}
    secure = history_from_sums(weights, raw_sums, samples)
    # As many rounds as really completed: only then do the two models have to agree.
    plain = train_plain(weights, learning_rate, samples, secure.completed_rounds)
    difference = max_difference(secure.weights, plain.weights)
    return TrainingResult(secure, plain, difference, rounds)


def _check_passwords(passwords: dict[int, str]) -> None:
    """Raise ValueError unless there is a password for each client.

    The server's password may be there too. Only a signed scenario uses it.
    """
    if set(passwords) - {SERVER_ID} != set(CLIENT_IDS):
        raise ValueError("passwords must hold the client ids 1 to 5, and 0 only for the server")


def _load_sums(dump: pathlib.Path, rounds: int) -> list[np.ndarray]:
    """Load the sums of the completed rounds, in order.

    An aborted round has no file. The server left its weights unchanged there and went on.
    """
    files = [dump / sum_file_name(round_no) for round_no in range(rounds)]
    return [np.load(file) for file in files if file.exists()]


# --- the command lines


def _server_arguments(scenario: Scenario, target_id: int, home, dump: str) -> list[str]:
    """Return the command line of the server. Port 0: the system picks a free one."""
    arguments = ["--port", "0", "--learning-rate", str(LEARNING_RATE), "--dump", dump]
    if scenario.attack is not None:
        arguments += ["--attack", scenario.attack, "--target", str(target_id)]
    if not scenario.defence_b:
        arguments.append("--no-fingerprints")
    if scenario.signed:
        arguments += ["--signed", "--home", str(home)]
    if scenario.recovery:
        arguments.append("--recovery")
        if not scenario.defence_a:
            arguments.append("--no-defence-a")
    if scenario.rounds > 1:
        arguments += ["--rounds", str(scenario.rounds)]
    return arguments


def _client_options(scenario: Scenario, dump: str) -> dict[int, list[str]]:
    """Return the command-line options of each client."""
    common = ["--dump", dump]
    if not scenario.defence_a:
        common.append("--no-defence-a")
    if not scenario.defence_b:
        common.append("--no-defence-b")
    if scenario.signed:
        common += ["--signed", "--evidence", dump]
    if scenario.recovery:
        common.append("--recovery")
    options = {client_id: list(common) for client_id in CLIENT_IDS}
    # These clients stop in the middle of the round, like a crashed process.
    for client_id in scenario.lost_before_upload:
        options[client_id] += ["--crash", "before-upload"]
    for client_id in scenario.lost_after_upload:
        options[client_id] += ["--crash", "after-upload"]
    return options


# --- the comparison


def _compare(
    name: str, target_id: int, uploads: int, survivors, dump: pathlib.Path
) -> ScenarioResult:
    """Compare the server's sum with the updates the clients really used.

    The comparisons are exact integer equalities, with no tolerance (section 8). The true sum
    is the sum over the clients that the server counted: all five without recovery.
    """
    scenario = SCENARIOS[name]
    result = ScenarioResult(name, completed=False, uploads=uploads, survivors=survivors)
    round_no = ROUND + scenario.rounds - 1
    sum_file = dump / sum_file_name(round_no)
    if not sum_file.exists():
        return result  # the round was aborted
    result.completed = True
    raw_sum = np.load(sum_file)
    updates = {
        client_id: np.load(dump / update_file_name(client_id, round_no))
        for client_id in survivors or CLIENT_IDS
    }
    result.sum_equals_true_sum = np.array_equal(raw_sum, add_mod(list(updates.values())))

    if scenario.attack == DIFFERENCE:
        # What this server looks at is the first sum minus the second.
        first_file = dump / sum_file_name(ROUND)
        if first_file.exists():
            target_update = np.load(dump / update_file_name(target_id, ROUND))
            difference = difference_of_sums(np.load(first_file), raw_sum)
            _compare_with_target(result, difference, target_update, target_id, slice(None))
    elif scenario.attack is not None:
        # The suppression attack cannot remove the other clients' b2 values (section 10).
        positions = ATTACKED_POSITIONS if scenario.attack == "suppression" else slice(None)
        _compare_with_target(result, raw_sum, updates[target_id], target_id, positions)
    return result


def _compare_with_target(
    result: ScenarioResult, found: np.ndarray, target_update: np.ndarray, target_id: int, positions
) -> None:
    """Note whether the attack has found the target's update, and if so rebuild its image."""
    result.sum_equals_target_update = np.array_equal(found[positions], target_update[positions])
    if result.sum_equals_target_update:
        # From here on only `found` is used, which is all that a real server has.
        rebuilt = reconstruct_input(recover_target_update(found), LEARNING_RATE)
        real_image, _ = default_sample(target_id)
        result.reconstructed = rebuilt
        result.reconstruction_error = float(np.abs(rebuilt - real_image).max())


def _count_evidence(dump: pathlib.Path, home) -> int:
    """Count the evidence records that hold for somebody who has only the public keys."""
    roster = load_roster(home)
    server_key = load_server_public_key(home)
    valid = 0
    for client_id in CLIENT_IDS:
        file = dump / evidence_file_name(client_id, ROUND)
        if not file.exists():
            continue
        with contextlib.suppress(ProtocolError):  # a malformed record does not count
            valid += verify_evidence(parse_evidence(file.read_bytes()), server_key, roster)
    return valid


def as_expected(result: ScenarioResult, target_id: int = 1) -> bool:
    """Say whether a result is the one that section 11, 12a or 12b gives.

    The target matters only for recovery-difference, where it is the client left out.
    """
    scenario = SCENARIOS[result.scenario]
    if scenario.signed:
        # Section 12a: every client can prove the attack, and an honest server leaves nothing.
        expected_records = 0 if scenario.attack is None else N_CLIENTS
        if result.evidence_records != expected_records:
            return False
    if scenario.recovery and result.completed:
        if result.survivors != scenario.expected_survivors(target_id):
            return False
    if scenario.attack == DIFFERENCE:
        # The limit that section 12b states: this is expected to work.
        return (
            result.uploads == N_CLIENTS - 1
            and result.sum_equals_true_sum is True
            and result.sum_equals_target_update is True
            and result.reconstruction_error <= MAX_RECONSTRUCTION_ERROR
        )
    if scenario.attack is not None and scenario.defence_b:
        # The fingerprints differ, so every client stops before it uploads.
        return not result.completed and result.uploads == 0
    expected_uploads = len(scenario.expected_survivors(target_id))
    if expected_uploads < THRESHOLD:
        # The server may give up before the last upload arrives, so their number can vary.
        return not result.completed and result.uploads <= expected_uploads
    if not result.completed or result.uploads != expected_uploads:
        return False
    if scenario.attack is None:
        return result.sum_equals_true_sum is True
    if scenario.defence_a:
        # The masks between the target and the others do not cancel.
        return result.sum_equals_true_sum is False and result.sum_equals_target_update is False
    # No defence: the masks cancel and the sum is the target's update.
    return (
        result.sum_equals_true_sum is True
        and result.sum_equals_target_update is True
        and result.reconstruction_error <= MAX_RECONSTRUCTION_ERROR
    )
