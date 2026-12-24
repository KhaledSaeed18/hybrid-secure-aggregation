"""The scripts with another number of clients (design specification, sections 2, 3 and 11).

The number comes from the roster. Whatever does not fit it is refused before a password is
asked for, so the input of these runs is empty unless a password is needed.
"""
import contextlib
import os
import secrets
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from secagg import demo, enrol
from secagg.errors import DemoError

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"


@pytest.fixture(autouse=True)
def safe_environment(monkeypatch, tmp_path):
    """Scripts must not reach the real key directory or write bytecode."""
    monkeypatch.setenv("SECAGG_HOME", str(tmp_path / "unused-home"))
    monkeypatch.setenv("PYTHONDONTWRITEBYTECODE", "1")


def launch(name, args, cwd):
    return subprocess.Popen(
        [sys.executable, str(SCRIPTS / name), *map(str, args)], cwd=cwd,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        start_new_session=True,
    )


def kill_group(process):
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(process.pid, signal.SIGKILL)
    process.wait(timeout=10)


def run_script(name, args, cwd, stdin="", timeout=60):
    """Run a script to its end and return (exit status, all output)."""
    process = launch(name, args, cwd)
    try:
        output, _ = process.communicate(stdin, timeout=timeout)
    finally:
        kill_group(process)
    return process.returncode, output


@pytest.fixture(scope="module")
def password():
    return secrets.token_urlsafe(16)


@pytest.fixture(scope="module")
def homes(tmp_path_factory, password):
    """Homes for 3, 5 and 7 clients, all with one password."""
    made = {}
    for n in (3, 5, 7):
        home = tmp_path_factory.mktemp(f"home{n}") / "home"
        enrol.create_keys(home, dict.fromkeys(range(1, n + 1), password))
        made[n] = home
    return made


def refused_before_any_password(status, output, message):
    """Status 1, the reason, and no password prompt: the input was empty."""
    assert status == 1, output
    assert message in output, output
    assert "Password" not in output and "Traceback" not in output


# --- usage errors (status 2)


@pytest.mark.parametrize("args", [
    ["--clients", "2"], ["--clients", "8"], ["--target", "0"], ["--clients", "4", "--target", "5"],
    ["--target", "6"], ["--clients", "3", "--recovery"],
])
def test_run_server_refuses_numbers_that_do_not_fit(tmp_path, args):
    status, output = run_script("run_server.py", ["--port", "0", *args], tmp_path)
    assert status == 2, output
    assert "usage:" in output and "listening" not in output


@pytest.mark.parametrize("script, args", [
    ("run_client.py", ["--id", "8", "--port", "1"]),
    ("run_client.py", ["--id", "0", "--port", "1"]),
    ("run_demo.py", ["--target", "8"]), ("setup_keys.py", ["--clients", "2"]),
    ("setup_keys.py", ["--clients", "8"]),
])
def test_ids_and_numbers_beyond_seven_are_usage_errors(tmp_path, script, args):
    status, output = run_script(script, args, tmp_path)
    assert status == 2, output


# --- the roster decides, before any password (status 1)


def test_run_client_refuses_an_id_that_is_not_in_the_roster(homes, tmp_path):
    status, output = run_script("run_client.py", ["--home", homes[5], "--id", "6",
                                                  "--port", "1"], tmp_path)
    refused_before_any_password(status, output, "client id must be 1 to 5")
    assert "roster: 5 clients" in output


def test_run_client_refuses_recovery_with_three_clients(homes, tmp_path):
    status, output = run_script("run_client.py", ["--home", homes[3], "--id", "1",
                                                  "--port", "1", "--recovery"], tmp_path)
    refused_before_any_password(status, output, "at least 4 clients")


def test_run_demo_refuses_a_target_that_is_not_in_the_roster(homes, tmp_path):
    status, output = run_script("run_demo.py", ["--home", homes[5], "--target", "6"], tmp_path)
    refused_before_any_password(status, output, "client id must be 1 to 5")


@pytest.mark.parametrize("scenario", ["recovery", "recovery-two-missing", "recovery-difference"])
def test_run_demo_refuses_a_scenario_that_does_not_fit_the_roster(homes, tmp_path, scenario):
    status, output = run_script("run_demo.py", ["--home", homes[3], "--scenario", scenario],
                                tmp_path)
    refused_before_any_password(status, output, f"{scenario}: this scenario is defined for")
    assert "not for 3" in output and "roster: 3 clients" in output


def test_run_demo_refuses_three_missing_for_seven_clients(homes, tmp_path):
    """With seven, three missing is not too many, so the scenario would show nothing."""
    status, output = run_script("run_demo.py", ["--home", homes[7], "--scenario",
                                                "recovery-three-missing"], tmp_path)
    refused_before_any_password(status, output, "defined for 4, 5, 6 clients, not for 7")


def test_run_training_and_run_demo_report_a_bad_roster_before_any_password(tmp_path):
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    (home / "roster.json").write_text('{"version": 1, "clients": {}, "size": 5}')
    for script in ("run_demo.py", "run_training.py"):
        status, output = run_script(script, ["--home", home], tmp_path)
        refused_before_any_password(status, output, "malformed roster file")


# --- setup_keys.py --clients


def test_setup_keys_refuses_a_smaller_set_up_before_any_password(homes, tmp_path):
    home = tmp_path / "home"
    shutil.copytree(homes[7], home)
    status, output = run_script("setup_keys.py", ["--home", home, "--clients", "3"], tmp_path)
    refused_before_any_password(status, output, "already exists")
    assert "--overwrite" in output


def test_setup_keys_with_overwrite_names_and_deletes_the_key_files_left_over(
    homes, tmp_path, password
):
    home = tmp_path / "home"
    shutil.copytree(homes[7], home)
    args = ["--home", home, "--clients", "3", "--same-password", "--overwrite"]
    # Without a password: the files are named first, and nothing is deleted.
    status, output = run_script("setup_keys.py", args, tmp_path)
    assert status == 1, output
    assert [line for line in output.splitlines() if line.startswith("will delete")] == [
        f"will delete {home / f'client{i}.key'}: it belongs to a set-up for more clients"
        for i in (4, 5, 6, 7)]
    assert len(list(home.glob("client*.key"))) == 7

    status, output = run_script("setup_keys.py", args, tmp_path, password + "\n")
    assert status == 0, output
    lines = output.splitlines()
    warned = [line for line in lines if line.startswith("will delete")]
    deleted = [line for line in lines if line.startswith("deleted")]
    assert len(warned) == len(deleted) == 4  # clients 4 to 7
    assert lines.index(warned[-1]) < min(i for i, line in enumerate(lines) if "wrote" in line)
    assert sorted(p.name for p in home.glob("client*.key")) == [
        "client1.key", "client2.key", "client3.key"]
    assert enrol.load_roster(home).cohort.n == 3
    assert password not in output


# --- the number reaches the server


@pytest.mark.parametrize("n", [3, 7])
def test_run_scenario_and_run_training_give_the_server_the_number_of_the_roster(
    homes, monkeypatch, n
):
    commands = []

    def stop(arguments, *rest, **options):
        commands.append(arguments)
        raise DemoError("no process is needed here")

    monkeypatch.setattr(demo, "run_processes", stop)
    passwords = dict.fromkeys(range(1, n + 1), "unused")
    with pytest.raises(DemoError):
        demo.run_scenario("honest", homes[n], passwords)
    with pytest.raises(DemoError):
        demo.run_training(homes[n], passwords, 1)
    assert [c[c.index("--clients") + 1] for c in commands] == [str(n)] * 2


def test_run_scenario_refuses_passwords_for_another_number(homes):
    with pytest.raises(ValueError):
        demo.run_scenario("honest", homes[3], dict.fromkeys(range(1, 6), "unused"))


# --- complete runs with real processes


@pytest.mark.parametrize("n, scenarios", [
    (3, ["honest", "attack", "attack-defence-b"]),
    (7, ["honest", "attack-defence-a", "recovery-two-missing"]),
])
def test_a_complete_demonstration_with_real_processes(homes, tmp_path, password, n, scenarios):
    args = ["--home", homes[n], "--same-password", "--target", n]
    for name in scenarios:
        args += ["--scenario", name]
    status, output = run_script("run_demo.py", args, tmp_path, password + "\n", timeout=240)
    assert status == 0, output
    assert f"roster: {n} clients" in output
    assert f"the same round message to all {n} clients" in output
    uploaded = [line for line in output.splitlines() if "Clients that uploaded" in line]
    assert uploaded and all(line.endswith(f" of {n}") for line in uploaded)
    assert password not in output


@pytest.mark.parametrize("n", [3, 7])
def test_training_with_real_processes(homes, tmp_path, password, n):
    status, output = run_script("run_training.py", ["--home", homes[n], "--same-password",
                                                    "--rounds", "2"], tmp_path, password + "\n",
                                timeout=240)
    assert status == 0, output
    assert f"roster: {n} clients" in output and "Completed rounds:" in output
    rows = [line.split() for line in output.splitlines()
            if line.strip().startswith(("start", "1", "2"))]
    assert rows and all(row[-1].endswith(f"/{n}") for row in rows)


def wait_for(process, text, limit=60):
    """Read lines of a process until one contains text; return all lines read."""
    lines = []
    deadline = time.monotonic() + limit
    while time.monotonic() < deadline:
        line = process.stdout.readline()
        if not line:
            break
        lines.append(line.rstrip("\n"))
        if text in line:
            return lines
    raise AssertionError(f"{text!r} did not appear: {lines}")


def test_a_client_that_the_server_does_not_expect_ends_with_status_1(homes, tmp_path, password):
    """Section 2: the server names it, the client gets only a closed connection."""
    server = launch("run_server.py", ["--port", "0", "--clients", "3"], tmp_path)
    try:
        lines = wait_for(server, "listening")
        port = lines[-1].split()[-1]
        extra = launch("run_client.py", ["--home", homes[5], "--id", "4", "--port", port],
                       tmp_path)
        try:
            output, _ = extra.communicate(password + "\n", timeout=60)
        finally:
            kill_group(extra)
        assert extra.returncode == 1, output
        assert "roster: 5 clients" in output
        assert "the connection ended before the first round began" in output
        lines = wait_for(server, "connection refused")
        assert "connection refused: client 4 is not one of the 3 clients" in lines[-1]
        clients = [launch("run_client.py", ["--home", homes[3], "--id", i, "--port", port],
                          tmp_path) for i in (1, 2, 3)]
        try:
            for client in clients:
                client.stdin.write(password + "\n")
                client.stdin.close()
            for client in clients:
                assert client.wait(timeout=60) == 0, client.stdout.read()
        finally:
            for client in clients:
                kill_group(client)
        rest, _ = server.communicate(timeout=60)
        assert server.returncode == 0, rest
        assert "masked updates received: 3" in rest
        assert any("waiting for 3 clients" in line for line in lines)
    finally:
        kill_group(server)
