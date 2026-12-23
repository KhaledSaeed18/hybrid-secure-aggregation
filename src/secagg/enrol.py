"""Key files and roster on disk, and reading passwords (design specification, section 3).

The setup step stands in for a public key infrastructure: it writes the five encrypted
key files and the roster of public keys that every client reads from its own disk (DS-5).
On request it also creates the server's signing key (section 12a).
"""

import getpass
import os
import pathlib
import sys
import tempfile

from cryptography.hazmat.primitives.asymmetric import rsa

from secagg.errors import KeyFileError
from secagg.identity import (
    Roster,
    generate_signing_key,
    public_key_from_der,
    public_key_to_der,
)
from secagg.keystore import load_key_file, save_key_file
from secagg.params import CLIENT_IDS, SERVER_ID

HOME_VARIABLE = "SECAGG_HOME"
MIN_PASSWORD_LENGTH = 8
PROJECT_ROOT = pathlib.Path(__file__).resolve().parents[2]


def default_home() -> pathlib.Path:
    """Return the directory for key files and roster. It is outside the repository (DS-4)."""
    value = os.environ.get(HOME_VARIABLE)
    if value:
        return pathlib.Path(value)
    return pathlib.Path.home() / ".secagg"


def key_file_path(home, party_id: int) -> pathlib.Path:
    """Return the path of the encrypted key file of a client, or of the server (SERVER_ID)."""
    name = "server" if party_id == SERVER_ID else f"client{party_id}"
    return pathlib.Path(home) / f"{name}.key"


def roster_path(home) -> pathlib.Path:
    """Return the path of the roster of public keys."""
    return pathlib.Path(home) / "roster.json"


def server_key_path(home) -> pathlib.Path:
    """Return the path of the server's encrypted key file."""
    return key_file_path(home, SERVER_ID)


def server_public_path(home) -> pathlib.Path:
    """Return the path of the server's public key."""
    return pathlib.Path(home) / "server.pub"


def _open_to_others(home: pathlib.Path) -> bool:
    """Say whether group or others have any access. Raises OSError if home is missing."""
    return bool(home.stat().st_mode & 0o077)


def create_keys(home, passwords: dict[int, str], *, overwrite: bool = False) -> Roster:
    """Generate five signing keys and write five encrypted key files and the roster.

    If `passwords` also holds SERVER_ID, the server gets a key file and a public key file
    as well (section 12a).

    Everything is checked before the first write. The files are then prepared in a
    temporary directory inside `home`, so an error during preparation (a full disk, for
    example) changes no existing file. After that they are moved into place one by one. Each
    move is atomic, so no file is ever half written, but the moves together are not: if
    the program is stopped between two of them, old and new files are mixed.
    """
    home = pathlib.Path(home)
    with_server = SERVER_ID in passwords
    targets = [key_file_path(home, client_id) for client_id in CLIENT_IDS] + [roster_path(home)]
    if with_server:
        targets += [server_key_path(home), server_public_path(home)]
    _check_setup(home, passwords, [] if overwrite else targets)

    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    keys = {client_id: generate_signing_key() for client_id in CLIENT_IDS}
    roster = Roster({client_id: key.public_key() for client_id, key in keys.items()})
    if with_server:
        keys[SERVER_ID] = generate_signing_key()
        server_public = public_key_to_der(keys[SERVER_ID].public_key())
        # As in the roster: a party with the same key could sign for the other one.
        if any(server_public == public_key_to_der(roster.public_key(i)) for i in CLIENT_IDS):
            raise ValueError("the server and a client have the same public key")

    # Inside home, because a move is one step only within one file system.
    with tempfile.TemporaryDirectory(dir=home, prefix=".setup-") as staging:
        for party_id, key in keys.items():
            save_key_file(key_file_path(staging, party_id), key, party_id, passwords[party_id])
        roster.save(roster_path(staging))
        if with_server:
            server_public_path(staging).write_bytes(server_public)
        for target in targets:
            os.replace(pathlib.Path(staging) / target.name, target)
    return roster


def _check_setup(home: pathlib.Path, passwords: dict[int, str], must_be_new) -> None:
    """Refuse a setup that cannot succeed or would be unsafe. Nothing is written here."""
    if set(passwords) - {SERVER_ID} != set(CLIENT_IDS):
        raise ValueError("passwords must hold the client ids 1 to 5, and 0 only for the server")
    if any(len(password) < MIN_PASSWORD_LENGTH for password in passwords.values()):
        raise ValueError(f"each password must have at least {MIN_PASSWORD_LENGTH} characters")
    for path in must_be_new:
        if path.exists():
            raise FileExistsError(f"{path} already exists")
    # DS-4: resolve() follows links, so a link cannot hide a place inside the repository.
    if home.resolve().is_relative_to(PROJECT_ROOT):
        raise ValueError("the key directory must be outside the source tree of this project")
    # Refused and not repaired: the directory may be shared with others on purpose.
    if home.exists() and _open_to_others(home):
        raise ValueError(f"{home} is accessible by group or others; it must have mode 0700")


def load_roster(home) -> Roster:
    """Load the public keys of the five clients. Every failure raises KeyFileError."""
    try:
        # Whoever can write to the directory could replace the roster, which we trust (DS-5).
        if _open_to_others(pathlib.Path(home)):
            raise KeyFileError("the key directory is accessible by group or others")
        return Roster.load(roster_path(home))
    except OSError as error:
        raise KeyFileError("cannot read the roster file") from error
    except ValueError as error:
        raise KeyFileError(f"malformed roster file: {error}") from error


def load_identity(home, client_id: int, password: str) -> tuple[rsa.RSAPrivateKey, Roster]:
    """Load a client's private key and the roster. Every failure raises KeyFileError."""
    if client_id not in CLIENT_IDS:
        raise KeyFileError("client id must be 1 to 5")
    roster = load_roster(home)
    private_key = load_key_file(key_file_path(home, client_id), client_id, password)
    # Section 3: the key must be the one the other clients know. Otherwise they would
    # reject everything this client signs.
    own_public = public_key_to_der(private_key.public_key())
    if own_public != public_key_to_der(roster.public_key(client_id)):
        raise KeyFileError("the private key does not match the roster")
    return private_key, roster


def load_server_public_key(home) -> rsa.RSAPublicKey:
    """Load the server's public key. Every failure raises KeyFileError.

    Like the roster it comes from our own disk, never from the server (DS-5).
    """
    try:
        if _open_to_others(pathlib.Path(home)):
            raise KeyFileError("the key directory is accessible by group or others")
        return public_key_from_der(server_public_path(home).read_bytes())
    except OSError as error:
        raise KeyFileError("cannot read the server's public key file") from error
    except ValueError as error:
        raise KeyFileError(f"malformed server public key file: {error}") from error


def load_server_key(home, password: str) -> rsa.RSAPrivateKey:
    """Load the server's private signing key. Every failure raises KeyFileError."""
    public_key = load_server_public_key(home)
    private_key = load_key_file(server_key_path(home), SERVER_ID, password)
    # The clients check with server.pub, so they would refuse anything this key signs.
    if public_key_to_der(private_key.public_key()) != public_key_to_der(public_key):
        raise KeyFileError("the server's private key does not match its public key")
    return private_key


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


def read_passwords(
    *, same_password: bool, confirm: bool, with_server: bool = False
) -> dict[int, str]:
    """Read the passwords of the five clients, or one password for all of them.

    With with_server, the server's password is read last, or is the common one too.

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
        password = read_one("all five clients" + (" and the server" if with_server else ""))
        passwords = {client_id: password for client_id in CLIENT_IDS}
        if with_server:
            passwords[SERVER_ID] = password
        return passwords
    passwords = {client_id: read_one(f"client {client_id}") for client_id in CLIENT_IDS}
    if with_server:
        passwords[SERVER_ID] = read_one("the server")
    return passwords
