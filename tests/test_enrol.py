"""Keys on disk: enrol.py (design specification, section 3).

One set of keys is made for the whole module. A test that changes files works on a copy.
"""
import secrets
import shutil
import stat
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from secagg import enrol
from secagg.errors import KeyFileError
from secagg.identity import Roster, public_key_to_der

IDS = (1, 2, 3, 4, 5)
REPOSITORY = Path(__file__).resolve().parent.parent
FILE_NAMES = {"client1.key", "client2.key", "client3.key", "client4.key", "client5.key",
              "roster.json"}


@pytest.fixture(scope="module")
def password():
    """One password for all five clients, so that a swapped file still decrypts."""
    return secrets.token_urlsafe(16)


@pytest.fixture(scope="module")
def created(tmp_path_factory, password):
    """(home, roster) of one set of keys. The home does not exist before create_keys."""
    home = tmp_path_factory.mktemp("enrol") / "home"
    roster = enrol.create_keys(home, dict.fromkeys(IDS, password))
    return home, roster


@pytest.fixture
def home_copy(created, tmp_path):
    """A private copy of the key directory that a test may damage."""
    target = tmp_path / "copy"
    shutil.copytree(created[0], target)
    return target


def contents(home):
    """All files of a directory and their bytes."""
    return {path.name: path.read_bytes() for path in home.iterdir()}


def test_the_default_home_is_the_value_of_secagg_home(monkeypatch, tmp_path):
    """DS-4: SECAGG_HOME chooses the key directory."""
    monkeypatch.setenv("SECAGG_HOME", str(tmp_path / "elsewhere"))
    assert enrol.default_home() == tmp_path / "elsewhere"


def test_the_default_home_falls_back_to_a_directory_in_the_users_home(monkeypatch):
    """DS-4: without SECAGG_HOME the directory is ~/.secagg."""
    monkeypatch.delenv("SECAGG_HOME", raising=False)
    assert enrol.default_home() == Path.home() / ".secagg"


@pytest.mark.parametrize("client_id", IDS)
def test_a_key_file_is_named_after_its_client(tmp_path, client_id):
    """Design section 3: the key file of client N is client<N>.key."""
    assert enrol.key_file_path(tmp_path, client_id) == tmp_path / f"client{client_id}.key"


def test_the_roster_file_is_named_roster_json(tmp_path):
    """Design section 3: the roster is roster.json."""
    assert enrol.roster_path(tmp_path) == tmp_path / "roster.json"


def test_create_keys_writes_five_key_files_and_a_roster(created):
    """Design section 3: exactly these six files."""
    home, _ = created
    assert {path.name for path in home.iterdir()} == FILE_NAMES


@pytest.mark.parametrize("client_id", IDS)
def test_a_key_file_has_mode_0600(created, client_id):
    """DS-4: only the owner can read a key file."""
    path = enrol.key_file_path(created[0], client_id)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_create_keys_creates_the_home_with_mode_0700(created):
    """DS-4: only the owner can enter the key directory."""
    assert stat.S_IMODE(created[0].stat().st_mode) == 0o700


def test_create_keys_returns_the_roster_that_it_saved(created):
    """Design section 3: the returned roster equals the file."""
    home, roster = created
    assert isinstance(roster, Roster)
    assert roster == Roster.load(enrol.roster_path(home))


@pytest.mark.parametrize("ids", [
    (1, 2), tuple(range(1, 9)), (1, 2, 3, 5), (2, 3, 4), (-1, 1, 2, 3), (1, 2, 3, 4.0), (),
], ids=["two", "eight", "gap", "not_from_one", "negative", "float", "none"])
def test_create_keys_needs_passwords_for_exactly_the_ids_1_to_n(tmp_path, ids):
    """Design section 3, DS-28: passwords hold exactly ids 1..n, n from 3 to 7."""
    passwords = {i: secrets.token_urlsafe(16) for i in ids}
    with pytest.raises(ValueError):
        enrol.create_keys(tmp_path / "home", passwords)


def test_create_keys_refuses_a_password_of_seven_characters(tmp_path):
    """Design section 3: each password has at least 8 characters."""
    passwords = {i: secrets.token_urlsafe(16) for i in IDS}
    passwords[4] = secrets.token_urlsafe(16)[:7]
    with pytest.raises(ValueError):
        enrol.create_keys(tmp_path / "home", passwords)


def test_create_keys_accepts_passwords_of_eight_characters(tmp_path):
    """Design section 3: 8 characters is enough."""
    passwords = {i: secrets.token_urlsafe(16)[:8] for i in IDS}
    enrol.create_keys(tmp_path / "home", passwords)
    enrol.load_identity(tmp_path / "home", 1, passwords[1])


def test_create_keys_changes_nothing_when_all_files_exist(home_copy, password):
    """Design section 3: without overwrite, existing files stay byte for byte."""
    before = contents(home_copy)
    with pytest.raises(FileExistsError):
        enrol.create_keys(home_copy, dict.fromkeys(IDS, password))
    assert contents(home_copy) == before


@pytest.mark.parametrize("name", ["client1.key", "client5.key", "roster.json"])
def test_one_existing_target_file_stops_create_keys_before_it_writes(tmp_path, password, name):
    """Design section 3: nothing is written if any target file exists."""
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    (home / name).write_bytes(b"already here")
    with pytest.raises(FileExistsError):
        enrol.create_keys(home, dict.fromkeys(IDS, password))
    assert contents(home) == {name: b"already here"}


def test_create_keys_replaces_the_files_when_overwrite_is_true(home_copy):
    """Design section 3: overwrite=True makes new keys and a new roster."""
    before = contents(home_copy)
    new_password = secrets.token_urlsafe(16)
    roster = enrol.create_keys(home_copy, dict.fromkeys(IDS, new_password), overwrite=True)
    after = contents(home_copy)
    assert set(after) == FILE_NAMES
    assert all(after[name] != before[name] for name in FILE_NAMES)
    assert roster == Roster.load(enrol.roster_path(home_copy))
    enrol.load_identity(home_copy, 2, new_password)


@pytest.mark.parametrize("client_id", IDS)
def test_load_identity_returns_the_key_that_the_roster_names(created, password, client_id):
    """Design section 3: the public half of the key is the roster entry."""
    home, roster = created
    key, loaded = enrol.load_identity(home, client_id, password)
    assert isinstance(key, rsa.RSAPrivateKey)
    assert loaded == roster
    assert public_key_to_der(key.public_key()) == public_key_to_der(roster.public_key(client_id))


def test_a_wrong_password_is_a_key_file_error(created):
    """Design section 3: authentication failed."""
    with pytest.raises(KeyFileError):
        enrol.load_identity(created[0], 1, secrets.token_urlsafe(16))


def test_a_missing_key_file_is_a_key_file_error(home_copy, password):
    """Design section 3: every loading failure is a KeyFileError."""
    enrol.key_file_path(home_copy, 2).unlink()
    with pytest.raises(KeyFileError):
        enrol.load_identity(home_copy, 2, password)


def test_a_missing_roster_is_a_key_file_error(home_copy, password):
    """DS-5: without a roster on disk a client cannot start."""
    enrol.roster_path(home_copy).unlink()
    with pytest.raises(KeyFileError):
        enrol.load_identity(home_copy, 2, password)


@pytest.mark.parametrize("content", [b"", b"not json", b"{}", b"\xff\xfe", b"[1, 2]"],
                         ids=["empty", "text", "no_fields", "binary", "list"])
def test_a_malformed_roster_is_a_key_file_error(home_copy, password, content):
    """Design section 3: a broken roster is reported as a KeyFileError."""
    enrol.roster_path(home_copy).write_bytes(content)
    with pytest.raises(KeyFileError):
        enrol.load_identity(home_copy, 2, password)


def test_another_clients_key_file_is_a_key_file_error(home_copy, password):
    """Design section 3: a file given to the wrong client is rejected."""
    shutil.copyfile(enrol.key_file_path(home_copy, 1), enrol.key_file_path(home_copy, 2))
    with pytest.raises(KeyFileError):
        enrol.load_identity(home_copy, 2, password)


def test_a_valid_key_that_the_roster_does_not_name_is_a_key_file_error(
    home_copy, tmp_path, password
):
    """Design section 3: the public half of the key must equal the roster entry."""
    other = tmp_path / "other"
    enrol.create_keys(other, dict.fromkeys(IDS, password))
    shutil.copyfile(enrol.key_file_path(other, 3), enrol.key_file_path(home_copy, 3))
    with pytest.raises(KeyFileError):
        enrol.load_identity(home_copy, 3, password)


@pytest.mark.parametrize("mode", [0o755, 0o750], ids=oct)
def test_create_keys_refuses_a_home_that_others_can_access(tmp_path, password, mode):
    """Interface, enrol.create_keys: no mode bit of group or others."""
    home = tmp_path / "home"
    home.mkdir()
    home.chmod(mode)
    with pytest.raises(ValueError):
        enrol.create_keys(home, dict.fromkeys(IDS, password))
    assert contents(home) == {}


def test_create_keys_refuses_a_home_inside_the_repository(password):
    """DS-4: key files never enter the repository."""
    home = REPOSITORY / "tmp-keys-test"
    assert not home.exists()
    try:
        with pytest.raises(ValueError):
            enrol.create_keys(home, dict.fromkeys(IDS, password))
        assert not home.exists()
    finally:
        # Only there if the check is missing; the test must not leave key files behind.
        shutil.rmtree(home, ignore_errors=True)


def test_load_identity_refuses_a_home_that_others_can_access(home_copy, password):
    """Interface, enrol.load_identity: a KeyFileError."""
    home_copy.chmod(0o755)
    try:
        with pytest.raises(KeyFileError):
            enrol.load_identity(home_copy, 1, password)
    finally:
        home_copy.chmod(0o700)


# --- the server's key (interfaces, keys on disk and scripts)

SERVER = 0
ALL_IDS = (SERVER, *IDS)
SERVER_FILES = {"server.key", "server.pub"}


def make_server_home(base):
    """(home, passwords, roster) of one set of keys with a server key."""
    home = base / "home"
    passwords = {i: secrets.token_urlsafe(16) for i in ALL_IDS}
    roster = enrol.create_keys(home, passwords)
    return home, passwords, roster


@pytest.fixture(scope="module")
def with_server(tmp_path_factory):
    return make_server_home(tmp_path_factory.mktemp("enrol-server"))


@pytest.fixture(scope="module")
def other_server(tmp_path_factory):
    """A second, unrelated set of keys with a server key."""
    return make_server_home(tmp_path_factory.mktemp("enrol-other-server"))


@pytest.fixture
def server_copy(with_server, tmp_path):
    """A private copy of the key directory with a server key that a test may damage."""
    target = tmp_path / "server-copy"
    shutil.copytree(with_server[0], target)
    return target


def test_the_server_key_file_is_named_server_key(tmp_path):
    """Interfaces, keys on disk: server_key_path."""
    assert enrol.server_key_path(tmp_path) == tmp_path / "server.key"


def test_the_server_public_key_file_is_named_server_pub(tmp_path):
    """Interfaces, keys on disk: server_public_path."""
    assert enrol.server_public_path(tmp_path) == tmp_path / "server.pub"


def test_create_keys_with_a_server_password_writes_the_server_files_too(with_server):
    """Interfaces, keys on disk: create_keys with the ids 0..5."""
    assert {path.name for path in with_server[0].iterdir()} == FILE_NAMES | SERVER_FILES


def test_the_server_key_file_has_mode_0600(with_server):
    """Interfaces, keys on disk: server.key has mode 0600."""
    path = enrol.server_key_path(with_server[0])
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_create_keys_without_a_server_password_writes_no_server_file(created):
    """Interfaces, keys on disk: the server's key is made only when passwords holds id 0."""
    assert not enrol.server_key_path(created[0]).exists()
    assert not enrol.server_public_path(created[0]).exists()


@pytest.mark.parametrize("ids", [(0, 1, 2), (0, *range(1, 9)), (0, 1, 2, 4), (0,)],
                         ids=["zero_to_two", "zero_to_eight", "gap", "server_only"])
def test_create_keys_refuses_other_sets_of_ids_that_hold_the_server(tmp_path, ids):
    """Interfaces, keys on disk: passwords hold exactly ids 1..n or exactly 0..n."""
    passwords = {i: secrets.token_urlsafe(16) for i in ids}
    with pytest.raises(ValueError):
        enrol.create_keys(tmp_path / "home", passwords)


def test_create_keys_refuses_a_server_password_of_seven_characters(tmp_path):
    """Interfaces, keys on disk: each password has at least 8 characters."""
    passwords = {i: secrets.token_urlsafe(16) for i in ALL_IDS}
    passwords[SERVER] = secrets.token_urlsafe(16)[:7]
    with pytest.raises(ValueError):
        enrol.create_keys(tmp_path / "home", passwords)


@pytest.mark.parametrize("name", sorted(SERVER_FILES))
def test_one_existing_server_file_stops_create_keys_before_it_writes(home_copy, name):
    """Interfaces, keys on disk: the existence check covers the two server files."""
    (home_copy / name).write_bytes(b"already here")
    before = contents(home_copy)
    passwords = {i: secrets.token_urlsafe(16) for i in ALL_IDS}
    with pytest.raises(FileExistsError):
        enrol.create_keys(home_copy, passwords, overwrite=False)
    assert contents(home_copy) == before


def test_load_server_key_returns_the_private_half_of_the_server_public_key(with_server):
    """Interfaces, keys on disk: load_server_key and load_server_public_key agree."""
    home, passwords, _ = with_server
    key = enrol.load_server_key(home, passwords[SERVER])
    assert isinstance(key, rsa.RSAPrivateKey)
    assert public_key_to_der(key.public_key()) == public_key_to_der(
        enrol.load_server_public_key(home))


def test_server_pub_holds_the_der_public_key_of_the_server(with_server):
    """Interfaces, keys on disk: server.pub is the DER SubjectPublicKeyInfo."""
    home, passwords, _ = with_server
    key = enrol.load_server_key(home, passwords[SERVER])
    assert enrol.server_public_path(home).read_bytes() == public_key_to_der(key.public_key())


def test_the_server_public_key_differs_from_all_five_client_keys(with_server):
    """Interfaces, keys on disk: the server's key is its own."""
    home, _, roster = with_server
    server = public_key_to_der(enrol.load_server_public_key(home))
    assert server not in {public_key_to_der(roster.public_key(i)) for i in IDS}


def test_a_wrong_server_password_is_a_key_file_error(with_server):
    """Interfaces, keys on disk: load_server_key raises KeyFileError on any failure."""
    with pytest.raises(KeyFileError):
        enrol.load_server_key(with_server[0], secrets.token_urlsafe(16))


@pytest.mark.parametrize("name", sorted(SERVER_FILES))
def test_load_server_key_with_a_missing_server_file_is_a_key_file_error(
    server_copy, with_server, name
):
    """Interfaces, keys on disk: load_server_key needs server.key and server.pub."""
    (server_copy / name).unlink()
    with pytest.raises(KeyFileError):
        enrol.load_server_key(server_copy, with_server[1][SERVER])


def test_a_server_key_that_does_not_match_server_pub_is_a_key_file_error(
    server_copy, with_server, other_server
):
    """Interfaces, keys on disk: the key must match server.pub."""
    shutil.copyfile(enrol.server_public_path(other_server[0]),
                    enrol.server_public_path(server_copy))
    with pytest.raises(KeyFileError):
        enrol.load_server_key(server_copy, with_server[1][SERVER])


def test_a_client_key_file_in_place_of_the_server_key_is_a_key_file_error(
    server_copy, with_server
):
    """Design section 3: the password is right for the file, but its id is a client's."""
    shutil.copyfile(enrol.key_file_path(server_copy, 1), enrol.server_key_path(server_copy))
    with pytest.raises(KeyFileError):
        enrol.load_server_key(server_copy, with_server[1][1])


def test_load_server_key_refuses_a_home_that_others_can_access(server_copy, with_server):
    """Interfaces, keys on disk: the directory check of load_identity."""
    server_copy.chmod(0o755)
    try:
        with pytest.raises(KeyFileError):
            enrol.load_server_key(server_copy, with_server[1][SERVER])
    finally:
        server_copy.chmod(0o700)


def test_load_server_public_key_refuses_a_home_that_others_can_access(server_copy):
    """Interfaces, keys on disk: both loading functions apply the directory check."""
    server_copy.chmod(0o755)
    try:
        with pytest.raises(KeyFileError):
            enrol.load_server_public_key(server_copy)
    finally:
        server_copy.chmod(0o700)


def test_a_missing_server_pub_is_a_key_file_error(server_copy):
    """Interfaces, keys on disk: load_server_public_key."""
    enrol.server_public_path(server_copy).unlink()
    with pytest.raises(KeyFileError):
        enrol.load_server_public_key(server_copy)


def test_a_server_pub_of_random_bytes_is_a_key_file_error(server_copy):
    """Interfaces, keys on disk: server.pub must hold a public key."""
    enrol.server_public_path(server_copy).write_bytes(secrets.token_bytes(422))
    with pytest.raises(KeyFileError):
        enrol.load_server_public_key(server_copy)


def test_a_server_pub_with_a_2048_bit_key_is_a_key_file_error(server_copy):
    """Interfaces, keys on disk: the public key must be RSA-3072."""
    small = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    enrol.server_public_path(server_copy).write_bytes(small.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))
    with pytest.raises(KeyFileError):
        enrol.load_server_public_key(server_copy)
