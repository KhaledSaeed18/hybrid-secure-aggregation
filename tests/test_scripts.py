"""The command-line scripts, run the way a person runs them (design sections 3 and 11).

Every script runs in its own process group with a directory under tmp_path as its working
directory. Passwords go only through standard input (DS-4).
"""
import base64
import contextlib
import os
import re
import secrets
import shutil
import signal
import socket
import stat
import subprocess
import sys
import time
from pathlib import Path

import numpy as np
import pytest

from secagg import enrol, wire
from secagg.encoding import add_mod
from secagg.errors import KeyFileError
from secagg.params import D
from secagg.wire import MsgType, pack_id, pack_round

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
IDS = (1, 2, 3, 4, 5)
FILE_NAMES = {"client1.key", "client2.key", "client3.key", "client4.key", "client5.key",
              "roster.json"}


@pytest.fixture(autouse=True)
def safe_environment(monkeypatch, tmp_path):
    """Scripts must not reach the real key directory or write bytecode."""
    monkeypatch.setenv("SECAGG_HOME", str(tmp_path / "unused-home"))
    monkeypatch.setenv("PYTHONDONTWRITEBYTECODE", "1")


@pytest.fixture(scope="module")
def keys(tmp_path_factory):
    """(home, password) of one set of keys that all five clients open with one password."""
    home = tmp_path_factory.mktemp("scripts") / "home"
    password = secrets.token_urlsafe(16)
    enrol.create_keys(home, dict.fromkeys(IDS, password))
    return home, password


def launch(name, args, cwd):
    """Start a script in a new process group."""
    return subprocess.Popen(
        [sys.executable, str(SCRIPTS / name), *map(str, args)],
        cwd=cwd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        start_new_session=True,
    )


def kill_group(process):
    """Kill the script and everything it started, and collect it."""
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(process.pid, signal.SIGKILL)
    process.wait(timeout=10)


def group_is_empty(process):
    """True if no process of the script's group is left."""
    try:
        os.killpg(process.pid, 0)
    except ProcessLookupError:
        return True
    return False


def run_script(name, args, cwd, stdin="", timeout=60):
    """Run a script to its end and return (exit status, all output)."""
    process = launch(name, args, cwd)
    try:
        output, _ = process.communicate(stdin, timeout=timeout)
    finally:
        kill_group(process)
    return process.returncode, output


def contents(home):
    return {path.name: path.read_bytes() for path in home.iterdir()}


def message_lines(output):
    return [line for line in output.splitlines() if line.strip()]


def free_port():
    """A port that nothing listens on at the moment."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def assert_one_line_error(status, output):
    """Interface: exit status 1, one line, no traceback."""
    assert status == 1, output
    assert "Traceback" not in output
    assert len(message_lines(output)) == 1, output


# --- setup_keys.py


@pytest.fixture(scope="module")
def setup_run(tmp_path_factory):
    """One run of setup_keys.py with one password: (home, password, status, output)."""
    base = tmp_path_factory.mktemp("setup")
    home = base / "home"
    password = secrets.token_urlsafe(16)
    environment = pytest.MonkeyPatch()
    environment.setenv("SECAGG_HOME", str(base / "unused-home"))
    environment.setenv("PYTHONDONTWRITEBYTECODE", "1")
    try:
        status, output = run_script(
            "setup_keys.py", ["--home", home, "--same-password"], base, password + "\n"
        )
    finally:
        environment.undo()
    return home, password, status, output


def test_setup_keys_creates_the_six_files(setup_run):
    """Design section 3: five key files and the roster."""
    home, _, status, output = setup_run
    assert status == 0, output
    assert {path.name for path in home.iterdir()} == FILE_NAMES


def test_setup_keys_prints_no_password_and_no_key_bytes(setup_run):
    """DS-4: only the location of the files is printed."""
    home, password, status, output = setup_run
    assert status == 0, output
    assert str(home) in output
    assert password not in output
    assert "PRIVATE KEY" not in output
    for client_id in IDS:
        data = enrol.key_file_path(home, client_id).read_bytes()
        key, _ = enrol.load_identity(home, client_id, password)
        secret = key.private_numbers().d
        for part in (data[17:33], data[45:77]):  # salt and start of the ciphertext
            assert part.hex() not in output
            assert base64.b64encode(part).decode()[:20] not in output
        assert str(secret)[:32] not in output
        assert format(secret, "x")[:32] not in output


def test_setup_keys_does_not_replace_files_without_overwrite(setup_run, tmp_path):
    """Design section 3: existing keys stay, with a one-line message."""
    home, password, _, _ = setup_run
    before = contents(home)
    status, output = run_script(
        "setup_keys.py", ["--home", home, "--same-password"], tmp_path, password + "\n"
    )
    assert_one_line_error(status, output)
    assert password not in output
    assert contents(home) == before


def test_setup_keys_replaces_the_files_with_overwrite(keys, tmp_path):
    """Design section 3: --overwrite makes new keys."""
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    for name in FILE_NAMES:
        (home / name).write_bytes(b"old")
    password = secrets.token_urlsafe(16)
    status, output = run_script(
        "setup_keys.py", ["--home", home, "--same-password", "--overwrite"], tmp_path,
        password + "\n",
    )
    assert status == 0, output
    enrol.load_identity(home, 5, password)


def test_setup_keys_reads_five_passwords_one_per_line(tmp_path):
    """Design section 3: each key file opens only with its own password."""
    home = tmp_path / "home"
    passwords = {i: secrets.token_urlsafe(16) for i in IDS}
    status, output = run_script(
        "setup_keys.py", ["--home", home], tmp_path,
        "".join(passwords[i] + "\n" for i in IDS),
    )
    assert status == 0, output
    assert not any(password in output for password in passwords.values())
    for client_id in IDS:
        enrol.load_identity(home, client_id, passwords[client_id])
        with pytest.raises(KeyFileError):
            enrol.load_identity(home, client_id, passwords[client_id % 5 + 1])


# --- run_demo.py


@pytest.fixture(scope="module")
def demo_run(keys, tmp_path_factory):
    """One run of three scenarios: (status, output, command lines seen while it ran)."""
    home, password = keys
    base = tmp_path_factory.mktemp("run-demo")
    args = ["--home", home, "--same-password", "--scenario", "honest",
            "--scenario", "attack", "--scenario", "attack-defence-b"]
    environment = pytest.MonkeyPatch()
    environment.setenv("SECAGG_HOME", str(base / "unused-home"))
    environment.setenv("PYTHONDONTWRITEBYTECODE", "1")
    commands = set()
    try:
        # The output goes to a file, so that a full pipe cannot stall the script while
        # this loop looks at the process list.
        with open(base / "output.txt", "w+") as log:
            process = subprocess.Popen(
                [sys.executable, str(SCRIPTS / "run_demo.py"), *map(str, args)],
                cwd=base, stdin=subprocess.PIPE, stdout=log, stderr=subprocess.STDOUT,
                text=True, start_new_session=True,
            )
            try:
                process.stdin.write(password + "\n")
                process.stdin.close()
                deadline = time.monotonic() + 90
                while process.poll() is None and time.monotonic() < deadline:
                    listing = subprocess.run(["ps", "-A", "-ww", "-o", "command="],
                                             capture_output=True, text=True, timeout=10)
                    commands.update(listing.stdout.splitlines())
                    time.sleep(0.05)
                status = process.wait(timeout=1)
            finally:
                kill_group(process)
            log.seek(0)
            output = log.read()
    finally:
        environment.undo()
    return status, output, commands


def test_run_demo_succeeds_when_every_scenario_gives_the_expected_result(demo_run):
    """Design section 11: exit status 0."""
    status, output, _ = demo_run
    assert status == 0, output


@pytest.mark.parametrize("heading", ["[1/3] honest:", "[2/3] attack:", "[3/3] attack-defence-b:"])
def test_run_demo_runs_every_scenario_named_on_the_command_line(demo_run, heading):
    """A repeated --scenario option runs all the named scenarios, in order."""
    status, output, commands = demo_run
    assert heading in output


def test_run_demo_prints_plain_text_without_the_password(demo_run, keys):
    """DS-4: no escape codes and no password in the output."""
    _, output, _ = demo_run
    assert "\x1b" not in output
    assert keys[1] not in output


def test_the_password_is_on_no_command_line(demo_run, keys):
    """DS-4: clients get their password through standard input."""
    _, _, commands = demo_run
    assert any("run_client.py" in command for command in commands)
    assert not any(keys[1] in command for command in commands)


def test_run_demo_with_a_wrong_password_fails_cleanly(keys, tmp_path):
    """Interface: status 1, no traceback, no process left behind."""
    password = secrets.token_urlsafe(16)
    process = launch(
        "run_demo.py",
        ["--home", keys[0], "--same-password", "--scenario", "honest"],
        tmp_path,
    )
    try:
        output, _ = process.communicate(password + "\n", timeout=90)
        assert process.returncode == 1, output
        assert "Traceback" not in output
        assert password not in output
        assert group_is_empty(process), "a child process is still running"
    finally:
        kill_group(process)


# --- run_client.py and run_server.py


def test_run_client_with_a_wrong_password_gives_a_one_line_error(keys, tmp_path):
    """Design section 3: authentication failed."""
    password = secrets.token_urlsafe(16)
    status, output = run_script(
        "run_client.py", ["--id", 1, "--port", free_port(), "--home", keys[0]], tmp_path,
        password + "\n",
    )
    assert_one_line_error(status, output)
    assert password not in output


def test_run_client_without_a_key_file_gives_a_one_line_error(tmp_path):
    """Interface: a missing key file is a handled error."""
    status, output = run_script(
        "run_client.py", ["--id", 1, "--port", free_port(), "--home", tmp_path / "empty"],
        tmp_path, secrets.token_urlsafe(16) + "\n",
    )
    assert_one_line_error(status, output)


def test_run_client_with_no_server_gives_a_one_line_error(keys, tmp_path):
    """Interface: connection refused is a handled error."""
    home, password = keys
    status, output = run_script(
        "run_client.py", ["--id", 1, "--port", free_port(), "--home", home], tmp_path,
        password + "\n",
    )
    assert_one_line_error(status, output)


def test_run_client_refuses_an_id_outside_1_to_5(keys, tmp_path):
    """Design section 1: five clients with the ids 1 to 5."""
    home, password = keys
    status, output = run_script(
        "run_client.py", ["--id", 9, "--port", free_port(), "--home", home], tmp_path,
        password + "\n",
    )
    assert status != 0
    assert "Traceback" not in output


@pytest.mark.parametrize("name", ["run_server.py", "run_client.py"])
def test_the_dump_option_says_that_it_is_for_demonstration(tmp_path, name):
    """Design section 8: the dump stands in for the test-only hook."""
    status, output = run_script(name, ["--help"], tmp_path)
    assert status == 0, output
    assert "--dump" in output
    assert "demonstration" in output.lower()


def wait_until_listening(port, server):
    """Connect and hang up until the server accepts. It ignores such a connection."""
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        assert server.poll() is None, "the server ended early"
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
            return
        except OSError:
            time.sleep(0.05)
    pytest.fail("the server does not listen")


def test_a_round_started_by_hand_dumps_updates_that_add_up_to_the_sum(keys, tmp_path):
    """Design section 11, honest, from another directory; interfaces: dump files are 0600."""
    home, password = keys
    dump = tmp_path / "dump"
    dump.mkdir()
    port = free_port()
    processes = []
    outputs = []
    try:
        server = launch("run_server.py", ["--port", port, "--dump", dump], tmp_path)
        processes.append(server)
        wait_until_listening(port, server)
        for client_id in IDS:
            client = launch(
                "run_client.py",
                ["--id", client_id, "--port", port, "--home", home, "--dump", dump],
                tmp_path,
            )
            processes.append(client)
            client.stdin.write(password + "\n")
            client.stdin.close()
            client.stdin = None
        for process in processes:
            output, _ = process.communicate(timeout=45)
            outputs.append(output)
    finally:
        for process in processes:
            kill_group(process)

    assert [process.returncode for process in processes] == [0] * 6, outputs
    assert not any(password in output for output in outputs)
    total = np.load(dump / "sum-round0.npy")
    updates = [np.load(dump / f"update-client{i}-round0.npy") for i in IDS]
    assert total.dtype == np.uint32 and total.shape == (D,)
    assert np.array_equal(add_mod(updates), total)
    names = ["sum-round0.npy"] + [f"update-client{i}-round0.npy" for i in IDS]
    assert {name: stat.S_IMODE((dump / name).stat().st_mode) for name in names} == dict.fromkeys(
        names, 0o600
    )


def test_run_client_exits_with_status_1_when_the_connection_breaks_in_a_round(keys, tmp_path):
    """Interface, run_client.py: a broken round is an error, without a traceback."""
    home, password = keys
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(30)
        port = listener.getsockname()[1]
        process = launch("run_client.py", ["--id", 1, "--port", port, "--home", home], tmp_path)
        try:
            process.stdin.write(password + "\n")
            process.stdin.close()
            process.stdin = None
            connection, _ = listener.accept()
            with connection:
                assert wire.recv_frame(connection, 20) == (MsgType.HELLO, pack_id(1))
                wire.send_frame(connection, MsgType.ROUND_START, pack_round(0))
                assert wire.recv_frame(connection, 20)[0] == MsgType.KEY_ADVERT
            output, _ = process.communicate(timeout=20)
        finally:
            kill_group(process)
    assert process.returncode == 1, output
    assert "Traceback" not in output
    assert password not in output
    lines = message_lines(output)
    assert len(lines) <= 10 and all(len(line) < 300 for line in lines), output


# --- run_demo.py and signals


def children_of_the_demo(home, temp):
    """{pid: command} of the client and server scripts that belong to one demonstration run.

    A client has the key directory on its command line, the server a path in the
    temporary directory.
    """
    listing = subprocess.run(["ps", "-A", "-ww", "-o", "pid=,command="],
                             capture_output=True, text=True, timeout=10)
    found = {}
    for line in listing.stdout.splitlines():
        pid, _, command = line.strip().partition(" ")
        if ("run_client.py" in command or "run_server.py" in command) and (
            str(home) in command or str(temp) in command
        ):
            found[int(pid)] = command
    return found


@pytest.mark.parametrize("signal_number", [signal.SIGTERM, signal.SIGHUP],
                         ids=["SIGTERM", "SIGHUP"])
def test_a_signal_stops_run_demo_its_children_and_removes_its_files(
    keys, tmp_path, monkeypatch, signal_number
):
    """Interface, run_demo.py: these signals are treated like Ctrl-C."""
    home = tmp_path / "home"
    shutil.copytree(keys[0], home)
    temp = tmp_path / "temp"
    temp.mkdir()
    monkeypatch.setenv("TMPDIR", str(temp))
    args = ["--home", home, "--same-password", "--scenario", "honest",
            "--scenario", "attack", "--scenario", "attack-defence-b"]
    # The output goes to a file, so that a full pipe cannot stall the script.
    with open(tmp_path / "output.txt", "w+") as log:
        process = subprocess.Popen(
            [sys.executable, str(SCRIPTS / "run_demo.py"), *map(str, args)],
            cwd=tmp_path, stdin=subprocess.PIPE, stdout=log, stderr=subprocess.STDOUT,
            text=True, start_new_session=True,
        )
        try:
            process.stdin.write(keys[1] + "\n")
            process.stdin.close()
            deadline = time.monotonic() + 60
            commands = ""
            while not ("run_server.py" in commands and "run_client.py" in commands):
                assert process.poll() is None, "run_demo ended before its children were seen"
                assert time.monotonic() < deadline, "no child process appeared"
                time.sleep(0.02)
                commands = " ".join(children_of_the_demo(home, temp).values())

            process.send_signal(signal_number)
            process.wait(timeout=10)

            deadline = time.monotonic() + 2
            while children_of_the_demo(home, temp) and time.monotonic() < deadline:
                time.sleep(0.05)
            assert children_of_the_demo(home, temp) == {}
            assert [path.name for path in temp.iterdir() if path.name.startswith("secagg")] == []
        finally:
            kill_group(process)
            for pid in children_of_the_demo(home, temp):
                with contextlib.suppress(ProcessLookupError):
                    os.kill(pid, signal.SIGKILL)


# --- run_training.py


@pytest.fixture(scope="module")
def training_script_run(keys, tmp_path_factory):
    """One run of run_training.py for three rounds with a plot: (status, output, plot)."""
    home, password = keys
    base = tmp_path_factory.mktemp("run-training")
    plot = base / "loss.png"
    environment = pytest.MonkeyPatch()
    environment.setenv("SECAGG_HOME", str(base / "unused-home"))
    environment.setenv("PYTHONDONTWRITEBYTECODE", "1")
    args = ["--home", home, "--same-password", "--rounds", 3, "--plot", plot]
    try:
        status, output = run_script(
            "run_training.py", args, base, password + "\n", timeout=90)
    finally:
        environment.undo()
    return status, output, plot


def test_run_training_succeeds(training_script_run):
    """Interfaces, run_training.py: all rounds completed and the models agree."""
    status, output, _ = training_script_run
    assert status == 0, output


def test_run_training_prints_one_line_per_round(training_script_run):
    """Interfaces, run_training.py: a table with one line per round."""
    _, output, _ = training_script_run
    numbered = [line for line in output.splitlines() if re.match(r"\s*\d+\s", line)]
    assert len(numbered) >= 3, output


def test_run_training_prints_plain_text_without_the_password(training_script_run, keys):
    """DS-4: no escape codes, no traceback and no password in the output."""
    _, output, _ = training_script_run
    assert "\x1b" not in output
    assert "Traceback" not in output
    assert keys[1] not in output


def test_run_training_writes_the_plot_as_a_png_file(training_script_run):
    """Interfaces, run_training.py: --plot."""
    _, output, plot = training_script_run
    assert plot.is_file(), output
    assert plot.read_bytes().startswith(b"\x89PNG")


def test_run_training_refuses_a_plot_file_inside_the_repository(keys, tmp_path):
    """Interfaces, run_training.py: the file must not lie inside the repository."""
    home, password = keys
    plot = SCRIPTS.parent / f"refused-plot-{secrets.token_hex(8)}.png"
    assert not plot.exists()
    try:
        status, output = run_script(
            "run_training.py",
            ["--home", home, "--same-password", "--rounds", 1, "--plot", plot],
            tmp_path, password + "\n", timeout=90,
        )
        assert status == 1, output
        assert "Traceback" not in output
        assert password not in output
        assert not plot.exists()
    finally:
        plot.unlink(missing_ok=True)


def test_run_training_with_a_wrong_password_gives_a_one_line_error(keys, tmp_path):
    """Interfaces, scripts: a wrong password is a handled error."""
    password = secrets.token_urlsafe(16)
    status, output = run_script(
        "run_training.py", ["--home", keys[0], "--same-password", "--rounds", 3], tmp_path,
        password + "\n", timeout=90,
    )
    assert_one_line_error(status, output)
    assert password not in output
