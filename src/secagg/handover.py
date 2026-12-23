"""What the processes of the demonstration hand to the program that started them.

These are lines on their standard output and files in the --dump directory. The scripts
write them with the functions here, and demo.py reads them. A real server would never see
the files of the clients.
"""

import os
import pathlib
import re

import numpy as np

LISTENING_LINE = re.compile(r"listening on 127\.0\.0\.1 port (\d+)")
UPLOADS_LINE = re.compile(r"round \d+: masked updates received: (\d+)")
SURVIVORS_LINE = re.compile(r"round \d+: updates in the sum: (none|\d(?:, \d)*)")


# --- lines that the server prints


def listening_line(port: int) -> str:
    """Return the line that LISTENING_LINE reads."""
    return f"listening on 127.0.0.1 port {port}"


def uploads_line(round_no: int, uploads: int) -> str:
    """Return the line that UPLOADS_LINE reads."""
    return f"round {round_no}: masked updates received: {uploads}"


def survivors_line(round_no: int, survivors) -> str:
    """Return the line that SURVIVORS_LINE reads. The server prints it only with recovery."""
    names = ", ".join(map(str, survivors)) if survivors else "none"
    return f"round {round_no}: updates in the sum: {names}"


def last_round(server_lines) -> tuple[int | None, tuple[int, ...] | None]:
    """Return (uploads, survivors) of the last round that the server reported.

    uploads is None if it reported none at all. survivors is None if it did not name any.
    """
    uploads = survivors = None
    for line in server_lines:
        if match := UPLOADS_LINE.fullmatch(line):
            uploads = int(match[1])
        if match := SURVIVORS_LINE.fullmatch(line):
            survivors = None if match[1] == "none" else tuple(map(int, match[1].split(", ")))
    return uploads, survivors


# --- files


def sum_file_name(round_no: int) -> str:
    """Return the name of the file with the raw sum of a round. The server writes it."""
    return f"sum-round{round_no}.npy"


def update_file_name(client_id: int, round_no: int) -> str:
    """Return the name of the file with the encoded update of a client. The client writes it."""
    return f"update-client{client_id}-round{round_no}.npy"


def evidence_file_name(client_id: int, round_no: int) -> str:
    """Return the name of an evidence file. The client writes it."""
    return f"evidence-client{client_id}-round{round_no}.bin"


def save_dump(path: pathlib.Path, array: np.ndarray) -> None:
    """Write an array to a file that only the owner can read. Used for --dump.

    An encoded update is what the masks are there to hide, so its file is private from the
    moment it exists. numpy.save with a path would create it with the default mode.
    """
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "wb") as file:
        os.fchmod(descriptor, 0o600)  # a file left by an earlier run keeps its old mode
        np.save(file, array)
