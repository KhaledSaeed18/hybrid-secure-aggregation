"""Key files and roster on disk, and reading passwords (design specification, section 3).

The setup step stands in for a public key infrastructure: it writes the five encrypted
key files and the roster of public keys that every client reads from its own disk (DS-5).
"""

import getpass
import os
import pathlib
import sys
import tempfile

from cryptography.hazmat.primitives.asymmetric import rsa

from secagg.errors import KeyFileError
from secagg.identity import Roster, generate_signing_key, public_key_to_der
from secagg.keystore import load_key_file, save_key_file
from secagg.params import CLIENT_IDS

HOME_VARIABLE = "SECAGG_HOME"
MIN_PASSWORD_LENGTH = 8


def default_home() -> pathlib.Path:
    """Return the directory for key files and roster. It is outside the repository (DS-4)."""
    value = os.environ.get(HOME_VARIABLE)
    if value:
        return pathlib.Path(value)
    return pathlib.Path.home() / ".secagg"


def key_file_path(home, client_id: int) -> pathlib.Path:
    """Return the path of one client's encrypted key file."""
    return pathlib.Path(home) / f"client{client_id}.key"


def roster_path(home) -> pathlib.Path:
    """Return the path of the roster of public keys."""
    return pathlib.Path(home) / "roster.json"


def create_keys(home, passwords: dict[int, str], *, overwrite: bool = False) -> Roster:
    """Generate five signing keys and write five encrypted key files and the roster.

    Everything is checked before the first write. The files are then prepared in a
    temporary directory and moved into place only when all six exist, so an error on the
    way (a full disk, for example) does not leave a half-written set.
    """
    home = pathlib.Path(home)
    if set(passwords) != set(CLIENT_IDS):
        raise ValueError("passwords must hold exactly the client ids 1 to 5")
    if any(len(password) < MIN_PASSWORD_LENGTH for password in passwords.values()):
        raise ValueError(f"each password must have at least {MIN_PASSWORD_LENGTH} characters")
    targets = [key_file_path(home, client_id) for client_id in CLIENT_IDS] + [roster_path(home)]
    if not overwrite:
        for target in targets:
            if target.exists():
                raise FileExistsError(f"{target} already exists")

    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    keys = {client_id: generate_signing_key() for client_id in CLIENT_IDS}
    roster = Roster({client_id: key.public_key() for client_id, key in keys.items()})

    # Inside home, because a move is one step only within one file system.
    with tempfile.TemporaryDirectory(dir=home, prefix=".setup-") as staging:
        for client_id in CLIENT_IDS:
            path = key_file_path(staging, client_id)
            save_key_file(path, keys[client_id], client_id, passwords[client_id])
        roster.save(roster_path(staging))
        for target in targets:
            os.replace(pathlib.Path(staging) / target.name, target)
    return roster


def load_identity(home, client_id: int, password: str) -> tuple[rsa.RSAPrivateKey, Roster]:
    """Load a client's private key and the roster. Every failure raises KeyFileError."""
    if client_id not in CLIENT_IDS:
        raise KeyFileError("client id must be 1 to 5")
    try:
        roster = Roster.load(roster_path(home))
    except OSError as error:
        raise KeyFileError("cannot read the roster file") from error
    except ValueError as error:
        raise KeyFileError(f"malformed roster file: {error}") from error

    private_key = load_key_file(key_file_path(home, client_id), client_id, password)
    # Section 3: the key must be the one the other clients know. Otherwise they would
    # reject everything this client signs.
    own_public = public_key_to_der(private_key.public_key())
    if own_public != public_key_to_der(roster.public_key(client_id)):
        raise KeyFileError("the private key does not match the roster")
    return private_key, roster


def read_password(prompt: str) -> str:
    """Read one password: hidden at a terminal, otherwise one line of standard input (DS-4).

    Only the newline is removed, because a space can be part of a password. The errors
    are raised after the except block, because a Unicode error holds the text it failed on.
    """
    problem = None
    try:
        if sys.stdin.isatty():
            password = getpass.getpass(prompt)
        else:
            line = sys.stdin.readline()
            if not line:
                raise EOFError
            password = line.removesuffix("\n")
        password.encode("utf-8")  # the key file needs it in this form
    except EOFError:
        problem = "no password was given"
    except UnicodeError:
        problem = "the password is not valid UTF-8 text"
    if problem is not None:
        raise ValueError(problem)
    return password


def read_passwords(*, same_password: bool, confirm: bool) -> dict[int, str]:
    """Read the passwords of the five clients, or one password for all of them.

    With confirm, each one is typed twice at a terminal, because a typing error in a new
    password would lock the key file. Piped input has no typing errors and is read once.
    """
    def read_one(name: str) -> str:
        password = read_password(f"Password for {name}: ")
        if confirm and sys.stdin.isatty():
            if read_password(f"Repeat the password for {name}: ") != password:
                raise ValueError("the two passwords are different")
        return password

    if same_password:
        password = read_one("all five clients")
        return {client_id: password for client_id in CLIENT_IDS}
    return {client_id: read_one(f"client {client_id}") for client_id in CLIENT_IDS}
