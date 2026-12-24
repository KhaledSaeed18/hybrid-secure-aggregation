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

from secagg.data import default_sample
from secagg.enrol import load_roster, load_server_public_key
from secagg.errors import DemoError, ProtocolError
from secagg.evidence import parse_evidence, verify_evidence
from secagg.handover import evidence_file_name, last_round, sum_file_name, update_file_name
from secagg.model import init_weights
from secagg.params import CLIENT_IDS, DEFAULT_LOCAL_STEPS, SERVER_ID
from secagg.processes import run_processes, temporary_directory
from secagg.results import ScenarioResult, compare
from secagg.scenarios import LEARNING_RATE, ROUND, SCENARIOS, Scenario
from secagg.training import (
    RoundCheck,
    TrainingHistory,
    check_local_steps,
    check_rounds,
    history_from_sums,
    max_difference,
    train_plain,
    weights_from_sums,
)


@dataclass(frozen=True)
class TrainingResult:
    """A protected training run next to the same training without protection."""

    secure: TrainingHistory  # from the sums the server process produced
    plain: TrainingHistory   # federated averaging, same starting weights and samples
    difference: float        # max_difference of the two final weights, for information
    rounds_requested: int
    check: RoundCheck        # every round compared alone; this decides


def run_scenario(
    name: str,
    home,
    passwords: dict[int, str],
    *,
    target_id: int = 1,
    local_steps: int = DEFAULT_LOCAL_STEPS,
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
    check_local_steps(local_steps)
    _check_passwords(passwords)
    scenario = SCENARIOS[name]
    if scenario.signed and SERVER_ID not in passwords:
        raise ValueError("a signed scenario also needs the server's password")
    deadline = time.monotonic() + timeout

    with temporary_directory() as dump:
        server_lines = run_processes(
            _server_arguments(scenario, target_id, local_steps, home, dump),
            _client_options(scenario, dump),
            home, passwords, python, deadline, echo,
            server_password=passwords[SERVER_ID] if scenario.signed else None,
        )
        uploads, survivors = last_round(server_lines)
        if uploads is None:
            raise DemoError("the server ended without a result")
        sums, updates = _load_numbers(pathlib.Path(dump), scenario.rounds)
        result = compare(name, target_id, uploads, survivors, sums, updates)
        if scenario.signed:
            result.evidence_records = _count_evidence(pathlib.Path(dump), home)
        return result


def run_training(
    home,
    passwords: dict[int, str],
    rounds: int,
    *,
    learning_rate: float = LEARNING_RATE,
    local_steps: int = DEFAULT_LOCAL_STEPS,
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
    check_local_steps(local_steps)
    _check_passwords(passwords)
    if timeout is None:
        timeout = 30 + 3 * rounds  # starting the processes, then a generous time per round
    deadline = time.monotonic() + timeout
    weights = init_weights(seed)  # the server process starts from the same seed

    with temporary_directory() as dump:
        server_arguments = [
            "--port", "0", "--rounds", str(rounds), "--seed", str(seed),
            # With "=", because argparse takes a separate value like -1e-05 for an option.
            f"--learning-rate={learning_rate}", "--local-steps", str(local_steps),
            "--dump", dump,
        ]
        # No options for the clients: both defences are on by default, and without --dump
        # no unmasked update is written anywhere.
        run_processes(server_arguments, {}, home, passwords, python, deadline, echo)
        raw_sums = _load_sums(pathlib.Path(dump), rounds)

    samples = {client_id: default_sample(client_id) for client_id in CLIENT_IDS}
    secure = history_from_sums(weights, raw_sums, samples)
    # As many rounds as really completed: only then do the two models have to agree.
    plain = train_plain(
        weights, learning_rate, samples, secure.completed_rounds, local_steps=local_steps
    )
    difference = max_difference(secure.weights, plain.weights)
    # Computed from the sums and the built-in samples: no client reports its update.
    models = [weights, *weights_from_sums(weights, raw_sums)]
    check = check_rounds(models, learning_rate, samples, local_steps=local_steps)
    return TrainingResult(secure, plain, difference, rounds, check)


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


def _load_numbers(dump: pathlib.Path, rounds: int):
    """Return the sum of every round, None for an aborted one, and the updates behind it."""
    sums, updates = [], []
    for round_no in range(ROUND, ROUND + rounds):
        sum_file = dump / sum_file_name(round_no)
        sums.append(np.load(sum_file) if sum_file.exists() else None)
        files = {i: dump / update_file_name(i, round_no) for i in CLIENT_IDS}
        updates.append({i: np.load(file) for i, file in files.items() if file.exists()})
    return sums, updates


# --- the command lines


def _server_arguments(
    scenario: Scenario, target_id: int, local_steps: int, home, dump: str
) -> list[str]:
    """Return the command line of the server. Port 0: the system picks a free one."""
    arguments = [
        "--port", "0", "--learning-rate", str(LEARNING_RATE),
        "--local-steps", str(local_steps), "--dump", dump,
    ]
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


# --- the evidence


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
