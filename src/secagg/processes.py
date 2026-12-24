"""One server and its clients as real processes: starting, watching and stopping them.

run_processes returns when all of them have ended by themselves. On every other way out, a
signal included, it stops the ones that still run.
"""

import contextlib
import os
import pathlib
import selectors
import signal
import subprocess
import tempfile
import threading
import time

from secagg.errors import DemoError
from secagg.handover import LISTENING_LINE

SCRIPTS = pathlib.Path(__file__).resolve().parents[2] / "scripts"
SERVER = "server"
STOP_SECONDS = 5  # how long a process gets to end before it is killed

# Besides Ctrl-C, these ask a program to end. SIGHUP is sent when the terminal is closed, and
# not every platform has it.
STOP_SIGNALS = [getattr(signal, name) for name in ("SIGTERM", "SIGHUP") if hasattr(signal, name)]


def run_processes(
    server_arguments, client_options, home, passwords, python, deadline, echo,
    *, server_password=None,
) -> list[str]:
    """Run one server and its clients to their end. Return the lines the server printed.

    server_password is given only if the server signs, because only then does it read one.
    client_options maps the id of every client to its further command-line options: one
    client process is started for each key.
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
                _start_clients(processes, python, match[1], home, passwords, client_options)
    finally:
        with _signals_held_back():
            _stop(processes)
    return server_lines


def _start_clients(processes, python, port, home, passwords, client_options) -> None:
    """Start the clients and give each one its own password."""
    for client_id in sorted(client_options):
        arguments = ["--id", str(client_id), "--port", port, "--home", str(home),
                     *client_options[client_id]]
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


# --- signals and cleaning up


def temporary_directory() -> tempfile.TemporaryDirectory:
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
