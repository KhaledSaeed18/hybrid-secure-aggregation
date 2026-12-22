"""The demonstration: one server and five clients as real processes (design section 11).

Each scenario starts six processes, lets them run one round, and compares the numbers they
wrote to a temporary directory. Those files stand in for the test-only hook of section 8.
A real server would never see the clients' files.

run_training uses the same six processes for several rounds. There only the server writes
its sums, so no unmasked update reaches the disk.
"""

import contextlib
import os
import pathlib
import re
import selectors
import signal
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass

import numpy as np

from secagg.attack import (
    ATTACKED_POSITIONS,
    difference_of_sums,
    reconstruct_input,
    recover_target_update,
)
from secagg.data import IMAGE_SIDE, default_sample
from secagg.encoding import add_mod
from secagg.enrol import load_roster, load_server_public_key
from secagg.errors import ProtocolError
from secagg.evidence import parse_evidence, verify_evidence
from secagg.model import init_weights
from secagg.params import CLIENT_IDS, N_CLIENTS, SERVER_ID, THRESHOLD
from secagg.training import TrainingHistory, history_from_sums, max_difference, train_plain

SCRIPTS = pathlib.Path(__file__).resolve().parents[2] / "scripts"
SERVER = "server"
LEARNING_RATE = 0.1
ROUND = 0          # each scenario runs with new processes, and all but one run one round
STOP_SECONDS = 5   # how long a process gets to end before it is killed

# Besides Ctrl-C, these ask a program to end. SIGHUP is sent when the terminal is closed, and
# not every platform has it.
STOP_SIGNALS = [getattr(signal, name) for name in ("SIGTERM", "SIGHUP") if hasattr(signal, name)]

# The rebuilt pixels differ from the real ones only by the rounding of the fixed-point
# encoding (section 8). One percent of the pixel range [0, 1] is far above that.
MAX_RECONSTRUCTION_ERROR = 0.01

# Two lines that the server process prints and this module reads.
LISTENING_LINE = re.compile(r"listening on 127\.0\.0\.1 port (\d+)")
UPLOADS_LINE = re.compile(r"round \d+: masked updates received: (\d+)")
SURVIVORS_LINE = re.compile(r"round \d+: updates in the sum: (none|\d(?:, \d)*)")

# The attack of recovery-difference: compare the sums of two rounds with one model.
DIFFERENCE = "difference"


class DemoError(Exception):
    """A process of the demonstration failed or did not finish in time."""


@dataclass(frozen=True)
class Scenario:
    """The settings of one row of the table in section 11."""

    title: str
    attack: str | None  # None, "suppression", "learning_rate" or "difference"
    defence_a: bool
    defence_b: bool
    signed: bool = False  # signed round messages and evidence (section 12a)
    recovery: bool = False  # dropout recovery (section 12b)
    # Clients that stop like a crashed process, before or after their upload.
    lost_before_upload: tuple[int, ...] = ()
    lost_after_upload: tuple[int, ...] = ()

    @property
    def rounds(self) -> int:
        """How many rounds the scenario needs."""
        return 2 if self.attack == DIFFERENCE else 1

    def expected_survivors(self, target_id: int = 1) -> tuple[int, ...]:
        """Return the clients whose updates should be in the sum of the last round."""
        lost = set(self.lost_before_upload)
        if self.attack == DIFFERENCE:
            lost.add(target_id)
        return tuple(i for i in CLIENT_IDS if i not in lost)


SCENARIOS = {
    "honest": Scenario("Honest server, both defences on", None, True, True),
    "attack": Scenario("Suppression attack, no defence", "suppression", False, False),
    "attack-defence-a": Scenario("Suppression attack, defence A", "suppression", True, False),
    "attack-defence-b": Scenario("Suppression attack, defence B", "suppression", False, True),
    "attack-both": Scenario("Suppression attack, both defences", "suppression", True, True),
    "lr-attack": Scenario("Learning-rate attack, no defence", "learning_rate", False, False),
    "lr-attack-defence-a": Scenario(
        "Learning-rate attack, defence A", "learning_rate", True, False
    ),
    "lr-attack-defence-b": Scenario(
        "Learning-rate attack, defence B", "learning_rate", False, True
    ),
    "honest-signed": Scenario(
        "Honest server, signed round messages", None, True, True, signed=True
    ),
    "attack-evidence": Scenario(
        "Suppression attack, signed round messages", "suppression", True, True, signed=True
    ),
    "recovery": Scenario(
        "Dropout recovery, nobody missing", None, True, True, recovery=True
    ),
    "recovery-one-missing": Scenario(
        "Dropout recovery, one client lost before its upload", None, True, True,
        recovery=True, lost_before_upload=(3,),
    ),
    "recovery-two-missing": Scenario(
        "Dropout recovery, two clients lost before their uploads", None, True, True,
        recovery=True, lost_before_upload=(2, 5),
    ),
    "recovery-three-missing": Scenario(
        "Dropout recovery, three clients lost: too many", None, True, True,
        recovery=True, lost_before_upload=(1, 3, 4),
    ),
    "recovery-lost-after-upload": Scenario(
        "Dropout recovery, one client lost after its upload", None, True, True,
        recovery=True, lost_after_upload=(4,),
    ),
    "recovery-attack-defence-a": Scenario(
        "Suppression attack with recovery on, defence A", "suppression", True, False,
        recovery=True,
    ),
    "recovery-attack-defence-b": Scenario(
        "Suppression attack with recovery on, defence B", "suppression", False, True,
        recovery=True,
    ),
    "recovery-difference": Scenario(
        "A limit of recovery: the difference of two sums", DIFFERENCE, True, True,
        recovery=True,
    ),
}


@dataclass
class ScenarioResult:
    """What one scenario produced."""

    scenario: str
    completed: bool
    uploads: int                           # how many masked updates the server received
    sum_equals_true_sum: bool | None       # None when there is no sum
    sum_equals_target_update: bool | None  # None when there is no sum or no attack
    reconstruction_error: float | None     # largest pixel error; None unless the attack worked
    reconstructed: np.ndarray | None       # the rebuilt 784 values, when available
    evidence_records: int | None = None    # valid records written; None if not signed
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

    with _temporary_directory() as dump:
        server_lines = _run_processes(
            _server_arguments(scenario, target_id, home, dump),
            _client_options(scenario, dump),
            home, passwords, python, deadline, echo,
            extra_options=_crash_options(scenario),
            server_password=passwords[SERVER_ID] if scenario.signed else None,
        )
        uploads = None
        survivors = None
        for line in server_lines:  # the last round counts
            if match := UPLOADS_LINE.fullmatch(line):
                uploads = int(match[1])
            if match := SURVIVORS_LINE.fullmatch(line):
                survivors = None if match[1] == "none" else tuple(map(int, match[1].split(", ")))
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

    with _temporary_directory() as dump:
        server_arguments = [
            "--port", "0", "--rounds", str(rounds), "--seed", str(seed),
            # With "=", because argparse takes a separate value like -1e-05 for an option.
            f"--learning-rate={learning_rate}", "--dump", dump,
        ]
        # No options for the clients: both defences are on by default, and without --dump
        # no unmasked update is written anywhere.
        _run_processes(server_arguments, [], home, passwords, python, deadline, echo)
        raw_sums = _load_sums(pathlib.Path(dump), rounds)

    samples = {client_id: default_sample(client_id) for client_id in CLIENT_IDS}
    secure = history_from_sums(weights, raw_sums, samples)
    # As many rounds as really completed: only then do the two models have to agree.
    plain = train_plain(weights, learning_rate, samples, secure.completed_rounds)
    difference = max_difference(secure.weights, plain.weights)
    return TrainingResult(secure, plain, difference, rounds)


def _check_passwords(passwords: dict[int, str]) -> None:
    # The server's password may be there too. Only a signed scenario uses it.
    if set(passwords) - {SERVER_ID} != set(CLIENT_IDS):
        raise ValueError("passwords must hold the client ids 1 to 5, and 0 only for the server")


def _load_sums(dump: pathlib.Path, rounds: int) -> list[np.ndarray]:
    """Load the sums of the completed rounds, in order.

    An aborted round has no file. The server left its weights unchanged there and went on.
    """
    files = [dump / f"sum-round{round_no}.npy" for round_no in range(rounds)]
    return [np.load(file) for file in files if file.exists()]


# --- the processes


def _run_processes(
    server_arguments, client_options, home, passwords, python, deadline, echo,
    *, server_password=None, extra_options=None,
) -> list[str]:
    """Run one server and five clients to their end. Return the lines the server printed.

    server_password is given only if the server signs, because only then does it read one.
    client_options are for all clients; extra_options maps a client id to further ones.
    No process is left when this function ends, also when it ends with an exception.
    """
    processes = {}  # name -> process
    server_lines = []
    try:
        process = _start(processes, SERVER, python, "run_server.py", server_arguments)
        if server_password is not None:
            _send_password(process, server_password)
        for sender, line in _output_lines(processes, deadline):
            if echo is not None:
                echo(f"{sender}: {line}")
            if sender != SERVER:
                continue
            server_lines.append(line)
            # The clients start only now, when there is a port to connect to.
            if match := LISTENING_LINE.fullmatch(line):
                _start_clients(processes, python, match[1], home, passwords, client_options,
                               extra_options or {})
    finally:
        with _signals_held_back():
            _stop(processes)
    return server_lines


def _temporary_directory() -> tempfile.TemporaryDirectory:
    """Create the directory for the dump files. A with block deletes it."""
    with _signals_held_back():
        return tempfile.TemporaryDirectory(prefix="secagg-demo-")


@contextlib.contextmanager
def _signals_held_back():
    """Let a signal that asks us to end take effect only after the block.

    Its exception could otherwise strike when a process or directory exists already but is
    not yet noted down, and nobody would clean it up. A child does not inherit this: starting
    a program sets every handled signal back to its default.
    """
    if threading.current_thread() is not threading.main_thread():
        yield  # Python runs signal handlers only in the main thread
        return
    arrived = []
    old_handlers = {}
    for number in [signal.SIGINT, *STOP_SIGNALS]:
        old_handlers[number] = signal.signal(number, lambda number, frame: arrived.append(number))
    try:
        yield
    finally:
        for number, handler in old_handlers.items():
            signal.signal(number, handler)
        if arrived:
            signal.raise_signal(arrived[0])  # now it does what the caller has set up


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


def _client_options(scenario: Scenario, dump: str) -> list[str]:
    """Return the options that all five clients of a scenario share."""
    options = ["--dump", dump]
    if not scenario.defence_a:
        options.append("--no-defence-a")
    if not scenario.defence_b:
        options.append("--no-defence-b")
    if scenario.signed:
        options += ["--signed", "--evidence", dump]
    if scenario.recovery:
        options.append("--recovery")
    return options


def _crash_options(scenario: Scenario) -> dict[int, list[str]]:
    """Return the options that make chosen clients stop in the middle of the round."""
    before = {i: ["--crash", "before-upload"] for i in scenario.lost_before_upload}
    after = {i: ["--crash", "after-upload"] for i in scenario.lost_after_upload}
    return before | after


def _start_clients(processes, python, port, home, passwords, options, extra_options) -> None:
    """Start the five clients and give each one its own password."""
    for client_id in CLIENT_IDS:
        arguments = ["--id", str(client_id), "--port", port, "--home", str(home), *options,
                     *extra_options.get(client_id, [])]
        process = _start(processes, f"client {client_id}", python, "run_client.py", arguments)
        _send_password(process, passwords[client_id])


def _send_password(process: subprocess.Popen, password: str) -> None:
    """Give a process its password on standard input.

    DS-4: never in another way. Other programs can see arguments and environment.
    """
    # If the process has already ended, its exit status tells the reason later.
    with contextlib.suppress(BrokenPipeError):
        process.stdin.write(password.encode("utf-8") + b"\n")


def _start(processes, name: str, python: str, script: str, arguments) -> subprocess.Popen:
    """Start one script and add it to `processes`, so that it will be stopped.

    Its error output goes to the same pipe as its normal output.
    """
    # -u: lines arrive when they are printed. utf8: the password is read as it was written.
    command = [python, "-u", "-X", "utf8", str(SCRIPTS / script), *arguments]
    with _signals_held_back():
        processes[name] = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
        )
    return processes[name]


def _output_lines(processes: dict[str, subprocess.Popen], deadline: float):
    """Yield (process name, line) until every process has ended.

    The caller may add processes while this runs. Raises DemoError at the deadline, or as
    soon as one process fails, because the others would wait for it.
    """
    unfinished_line = {}  # process name -> bytes after its last newline
    last_line = {}
    ended = set()
    while len(ended) < len(processes):
        remaining = deadline - time.monotonic()
        with selectors.DefaultSelector() as selector:
            for name, process in processes.items():
                if name not in ended:
                    selector.register(process.stdout, selectors.EVENT_READ, name)
            ready = selector.select(max(0, remaining))
        if remaining <= 0 or not ready:
            raise DemoError("the processes did not finish in time")
        for key, _ in ready:
            name = key.data
            chunk = os.read(key.fd, 65536)
            if not chunk:  # the process closed its output, so it is ending
                ended.add(name)
                _check_exit(name, processes[name], last_line.get(name, "no message"))
                continue
            *lines, rest = (unfinished_line.get(name, b"") + chunk).split(b"\n")
            unfinished_line[name] = rest
            for line in lines:
                last_line[name] = line.decode("utf-8", "replace")
                yield name, last_line[name]


def _check_exit(name: str, process: subprocess.Popen, last_line: str) -> None:
    """Raise DemoError unless the process ended with status 0."""
    try:
        status = process.wait(STOP_SECONDS)
    except subprocess.TimeoutExpired:
        raise DemoError(f"{name} did not end") from None
    if status != 0:
        # The scripts print one line before they exit with status 1.
        raise DemoError(f"{name}: {last_line.removeprefix('error: ')}")


def _stop(processes: dict[str, subprocess.Popen]) -> None:
    """Stop every process that still runs, and close the pipes."""
    for process in processes.values():
        if process.poll() is None:
            process.terminate()
    for process in processes.values():
        try:
            process.wait(STOP_SECONDS)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        process.stdin.close()
        process.stdout.close()


# --- the comparison


def _compare(
    name: str, target_id: int, uploads: int, survivors, dump: pathlib.Path
) -> ScenarioResult:
    """Compare the server's sum with the updates the clients really used.

    The comparisons are exact integer equalities, with no tolerance (section 8). The true sum
    is the sum over the clients that the server counted: all five without recovery.
    """
    result = ScenarioResult(name, False, uploads, None, None, None, None, survivors=survivors)
    last_round = ROUND + SCENARIOS[name].rounds - 1
    sum_file = dump / f"sum-round{last_round}.npy"
    if not sum_file.exists():
        return result  # the round was aborted
    result.completed = True
    raw_sum = np.load(sum_file)
    updates = {
        client_id: np.load(dump / f"update-client{client_id}-round{last_round}.npy")
        for client_id in CLIENT_IDS
        if survivors is None or client_id in survivors
    }
    result.sum_equals_true_sum = np.array_equal(raw_sum, add_mod(list(updates.values())))

    attack = SCENARIOS[name].attack
    if attack == DIFFERENCE:
        # From here on raw_sum is what this server computes: the first sum minus the second.
        first_file = dump / f"sum-round{ROUND}.npy"
        if not first_file.exists():
            return result
        raw_sum = difference_of_sums(np.load(first_file), raw_sum)
        updates[target_id] = np.load(dump / f"update-client{target_id}-round{ROUND}.npy")
    if attack is None:
        return result
    # The suppression attack cannot remove the other clients' b2 values (section 10).
    positions = ATTACKED_POSITIONS if attack == "suppression" else slice(None)
    result.sum_equals_target_update = np.array_equal(
        raw_sum[positions], updates[target_id][positions]
    )
    if result.sum_equals_target_update:
        # From here on only the sum is used, which is all that a real server has.
        rebuilt = reconstruct_input(recover_target_update(raw_sum), LEARNING_RATE)
        real_image, _ = default_sample(target_id)
        result.reconstructed = rebuilt
        result.reconstruction_error = float(np.abs(rebuilt - real_image).max())
    return result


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


# --- stopping


def stop_like_ctrl_c(signal_number, frame) -> None:
    """Signal handler: raise the exception of Ctrl-C, so that the processes are cleaned up.

    Without a handler these signals end the program at once and the processes stay behind.
    A second signal is ignored, because it would interrupt the cleaning up.
    """
    for number in STOP_SIGNALS:
        signal.signal(number, signal.SIG_IGN)
    raise KeyboardInterrupt


def install_stop_handlers() -> None:
    """Make SIGTERM and SIGHUP act like Ctrl-C. run_demo.py and run_training.py call this."""
    for number in STOP_SIGNALS:
        signal.signal(number, stop_like_ctrl_c)


# --- text output


def uploads_line(round_no: int, uploads: int) -> str:
    """Return the line that UPLOADS_LINE reads. The server script prints it."""
    return f"round {round_no}: masked updates received: {uploads}"


def listening_line(port: int) -> str:
    """Return the line that LISTENING_LINE reads. The server script prints it."""
    return f"listening on 127.0.0.1 port {port}"


def survivors_line(round_no: int, survivors) -> str:
    """Return the line that SURVIVORS_LINE reads. The server prints it only with recovery."""
    names = ", ".join(map(str, survivors)) if survivors else "none"
    return f"round {round_no}: updates in the sum: {names}"


def evidence_file_name(client_id: int, round_no: int) -> str:
    """Return the name of an evidence file. The client script writes it."""
    return f"evidence-client{client_id}-round{round_no}.bin"


def save_dump(path: pathlib.Path, array: np.ndarray) -> None:
    """Write an array to a file that only the owner can read. Both scripts use it for --dump.

    An encoded update is what the masks are there to hide, so its file is private from the
    moment it exists. numpy.save with a path would create it with the default mode.
    """
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "wb") as file:
        os.fchmod(descriptor, 0o600)  # a file left by an earlier run keeps its old mode
        np.save(file, array)


def render_image(x: np.ndarray) -> str:
    """Draw a picture of 784 values as 28 lines of text."""
    rows = np.asarray(x).reshape(IMAGE_SIDE, IMAGE_SIDE)
    return "\n".join("".join("#" if value >= 0.5 else "." for value in row) for row in rows)
