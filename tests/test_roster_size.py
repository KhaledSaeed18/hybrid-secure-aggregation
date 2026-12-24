"""The roster states its size (DS-30), and key files for another number (section 3).

A roster that has lost an entry must not be taken for a smaller one, and a set-up for fewer
clients must not leave usable key files of a larger one. A home made before the number could
be chosen keeps working.
"""
import base64
import json
import secrets
import shutil

import pytest

from secagg import enrol
from secagg.cohort import Cohort
from secagg.enrol import LeftoverFilesError
from secagg.errors import KeyFileError
from secagg.identity import Roster, public_key_to_der
from secagg.keystore import save_key_file

SIZES = range(3, 8)


def roster_data(roster):
    return {str(i): base64.b64encode(public_key_to_der(roster.public_key(i))).decode("ascii")
            for i in roster.cohort.ids}


# --- the file format


@pytest.mark.parametrize("n", SIZES)
def test_a_roster_states_its_size_unless_it_is_for_five(roster_of, tmp_path, n):
    path = tmp_path / "roster.json"
    roster_of(n).save(path)
    data = json.loads(path.read_text())
    assert data.get("size") == (None if n == 5 else n)
    assert type(data.get("size", 0)) is int
    assert Roster.load(path) == roster_of(n)


def test_a_roster_for_five_has_the_bytes_of_before(roster_of, tmp_path):
    """The old code wrote exactly this: json.dump with indent 2, version and clients."""
    path = tmp_path / "roster.json"
    roster_of(5).save(path)
    old = json.dumps({"version": 1, "clients": roster_data(roster_of(5))}, indent=2)
    assert path.read_text(encoding="ascii") == old


def write(path, data):
    path.write_text(json.dumps(data), encoding="ascii")
    return path


@pytest.mark.parametrize("change", [
    "no size, four entries", "no size, six entries", "no size, seven entries",
    "size 6, five entries", "size 4, five entries", "size 3, a gap", "size 2", "size 8",
    "size 5", "size true", "size 7.0", "size text", "size null",
])
def test_a_roster_whose_size_and_entries_do_not_agree_is_refused(roster_of, tmp_path, change):
    """DS-30: a lost entry is noticed, and five has only one form."""
    seven = roster_data(roster_of(7))
    first = {k: seven[str(k)] for k in range(1, 8)}

    def entries(*ids):
        return {str(i): first[i] for i in ids}

    data = {
        "no size, four entries": {"clients": entries(1, 2, 3, 4)},
        "no size, six entries": {"clients": entries(*range(1, 7))},
        "no size, seven entries": {"clients": entries(*range(1, 8))},
        "size 6, five entries": {"size": 6, "clients": entries(*range(1, 6))},
        "size 4, five entries": {"size": 4, "clients": entries(*range(1, 6))},
        "size 3, a gap": {"size": 3, "clients": entries(1, 2, 4)},
        "size 2": {"size": 2, "clients": entries(1, 2)},
        "size 8": {"size": 8, "clients": {**entries(*range(1, 8)), "8": first[1]}},
        "size 5": {"size": 5, "clients": entries(*range(1, 6))},
        "size true": {"size": True, "clients": entries(*range(1, 6))},
        "size 7.0": {"size": 7.0, "clients": entries(*range(1, 8))},
        "size text": {"size": "4", "clients": entries(1, 2, 3, 4)},
        "size null": {"size": None, "clients": entries(1, 2, 3, 4)},
    }[change]
    with pytest.raises(ValueError):
        Roster.load(write(tmp_path / "roster.json", {"version": 1, **data}))


# --- set-ups for another number


@pytest.fixture(scope="module")
def password():
    return secrets.token_urlsafe(16)


@pytest.fixture(scope="module")
def seven(tmp_path_factory, password):
    """A home with seven clients and the server."""
    home = tmp_path_factory.mktemp("seven") / "home"
    enrol.create_keys(home, dict.fromkeys(range(8), password))
    return home


@pytest.fixture
def seven_copy(seven, tmp_path):
    target = tmp_path / "home"
    shutil.copytree(seven, target)
    return target


def key_files(home):
    return sorted(path.name for path in home.glob("client*.key"))


def test_a_home_for_seven_loads_for_every_client(seven, password):
    roster = enrol.load_roster(seven)
    assert roster.cohort == Cohort(7)
    for client_id in range(1, 8):
        key, _ = enrol.load_identity(seven, client_id, password, roster=roster)
        expected = roster.public_key(client_id)
        assert public_key_to_der(key.public_key()) == public_key_to_der(expected)


def test_a_set_up_over_one_for_seven_is_refused_before_any_password(seven_copy):
    """setup_keys.py checks this before it asks; the leftover key files count as existing."""
    for n in SIZES:
        with pytest.raises(FileExistsError):
            enrol.check_new_setup(seven_copy, Cohort(n))
    enrol.roster_path(seven_copy).unlink()
    for name in ("client1.key", "client2.key", "client3.key"):
        (seven_copy / name).unlink()
    # Only the key files of clients 4 to 7 are left, and they still count.
    with pytest.raises(FileExistsError, match="client4.key"):
        enrol.check_new_setup(seven_copy, Cohort(3))
    assert enrol.leftover_key_files(seven_copy, Cohort(3)) == [
        enrol.key_file_path(seven_copy, i) for i in (4, 5, 6, 7)]


def test_a_set_up_for_three_over_one_for_seven_deletes_the_other_key_files(seven_copy, password):
    roster = enrol.create_keys(seven_copy, dict.fromkeys((1, 2, 3), password), overwrite=True)
    assert roster.cohort == Cohort(3) and enrol.load_roster(seven_copy) == roster
    assert key_files(seven_copy) == ["client1.key", "client2.key", "client3.key"]
    # The server's files are not part of a set-up without the server, so they stay.
    assert enrol.server_key_path(seven_copy).exists()
    enrol.load_identity(seven_copy, 3, password)


def test_a_failed_deletion_leaves_a_complete_set_up_and_a_useless_file(
    seven_copy, password, monkeypatch
):
    original = type(seven_copy).unlink

    def unlink(path, *arguments, **options):
        if path.name == "client6.key":
            raise PermissionError("not allowed")
        return original(path, *arguments, **options)

    monkeypatch.setattr(type(seven_copy), "unlink", unlink)
    with pytest.raises(LeftoverFilesError, match="client6.key"):
        enrol.create_keys(seven_copy, dict.fromkeys((1, 2, 3, 4), password), overwrite=True)
    monkeypatch.undo()
    assert key_files(seven_copy) == [f"client{i}.key" for i in (1, 2, 3, 4, 6)]
    roster = enrol.load_roster(seven_copy)
    assert roster.cohort == Cohort(4)
    for client_id in (1, 2, 3, 4):
        enrol.load_identity(seven_copy, client_id, password)
    with pytest.raises(KeyFileError, match="not in the roster of 4"):
        enrol.load_identity(seven_copy, 6, password)
    assert isinstance(LeftoverFilesError("x"), OSError)


def test_an_interruption_before_the_deletion_leaves_a_complete_set_up(
    seven_copy, password, monkeypatch
):
    def interrupted(home, cohort):
        raise KeyboardInterrupt

    monkeypatch.setattr(enrol, "leftover_key_files", interrupted)
    with pytest.raises(KeyboardInterrupt):
        enrol.create_keys(seven_copy, dict.fromkeys((1, 2, 3, 4, 5), password), overwrite=True)
    monkeypatch.undo()
    assert len(key_files(seven_copy)) == 7  # nothing was deleted
    assert enrol.load_roster(seven_copy).cohort == Cohort(5)
    for client_id in range(1, 6):
        enrol.load_identity(seven_copy, client_id, password)
    for client_id in (6, 7):
        with pytest.raises(KeyFileError, match="not in the roster of 5"):
            enrol.load_identity(seven_copy, client_id, password)


def test_a_larger_set_up_over_a_smaller_one_replaces_every_file(seven_copy, password):
    enrol.create_keys(seven_copy, dict.fromkeys((1, 2, 3), password), overwrite=True)
    old = enrol.load_roster(seven_copy)
    new = enrol.create_keys(seven_copy, dict.fromkeys(range(1, 7), password), overwrite=True)
    assert new.cohort == Cohort(6) and new != old
    assert key_files(seven_copy) == [f"client{i}.key" for i in range(1, 7)]
    for client_id in range(1, 7):
        enrol.load_identity(seven_copy, client_id, password)


# --- a home made before the number could be chosen


def test_a_home_written_in_the_old_format_works_unchanged(
    all_signing_keys, tmp_path, password
):
    """A version-1 roster of five public keys, and key files made with save_key_file."""
    home = tmp_path / "old"
    home.mkdir(mode=0o700)
    keys = {i: all_signing_keys[i] for i in range(1, 6)}
    roster = Roster({i: key.public_key() for i, key in keys.items()})
    text = json.dumps({"version": 1, "clients": roster_data(roster)}, indent=2)
    enrol.roster_path(home).write_text(text, encoding="ascii")
    for client_id, key in keys.items():
        save_key_file(enrol.key_file_path(home, client_id), key, client_id, password)

    loaded = enrol.load_roster(home)
    assert loaded == roster and loaded.cohort == Cohort(5)
    for client_id in range(1, 6):
        key, _ = enrol.load_identity(home, client_id, password, roster=loaded)
        expected = keys[client_id].public_key()
        assert public_key_to_der(key.public_key()) == public_key_to_der(expected)
    # Saved again, the roster has the same bytes.
    loaded.save(tmp_path / "again.json")
    assert (tmp_path / "again.json").read_text(encoding="ascii") == text
