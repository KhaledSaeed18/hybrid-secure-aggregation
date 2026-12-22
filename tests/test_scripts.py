"""The command-line scripts, run the way a person runs them (design sections 3 and 11).

Every script runs in its own process group with a directory under tmp_path as its working
directory. Passwords go only through standard input (DS-4).
"""
import base64
import contextlib
import os
import re
import secrets
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

import numpy as np
import pytest

from secagg import enrol
from secagg.encoding import add_mod
from secagg.errors import KeyFileError
from secagg.params import D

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
    home.mkdir()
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
    """Design section 11, honest: six processes started from another directory."""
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
