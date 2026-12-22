"""Checks the encrypted key file (design specification, section 3).

Layout: magic 12, client id 1, iterations 4, salt 16, nonce 12, ciphertext, tag 16.
The first four fields (33 bytes) are the associated data.
"""
import os
import secrets
import stat
import time

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from secagg import params
from secagg.errors import KeyFileError
from secagg.keystore import load_key_file, save_key_file

MAGIC = b"SECAGG-KF-v1"
OWNER = 2  # the client id used in most tests


def private_der(private_key):
    """Unencrypted PKCS#8 DER, made with the library directly."""
    return private_key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def derive_key(password, salt, iterations):
    """The password key of section 3, computed with the library directly."""
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations)
    return kdf.derive(password.encode("utf-8"))


def build_key_file(plaintext, password, magic=MAGIC, client_id=OWNER, iterations=600_000):
    """A key file built by hand. Its tag is always correct for the header it carries."""
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    header = magic + bytes([client_id]) + iterations.to_bytes(4, "big") + salt
    key = derive_key(password, salt, iterations)
    return header + nonce + AESGCM(key).encrypt(nonce, plaintext, header)


def flip_bit(data, position):
    changed = bytearray(data)
    changed[position] ^= 1
    return bytes(changed)


def write(tmp_path, content):
    path = tmp_path / "changed.key"
    path.write_bytes(content)
    return path


def error_text(path, client_id, password):
    with pytest.raises(KeyFileError) as caught:
        load_key_file(path, client_id, password)
    return str(caught.value)


@pytest.fixture(scope="module")
def password():
    return secrets.token_urlsafe(16)


@pytest.fixture(scope="module")
def saved(tmp_path_factory, signing_keys, password):
    """The bytes of one key file written by save_key_file for client 2."""
    path = tmp_path_factory.mktemp("keys") / "client2.key"
    save_key_file(path, signing_keys[OWNER], OWNER, password)
    return path.read_bytes()


# --- normal operation


def test_a_saved_key_loads_again(tmp_path, saved, signing_keys, password):
    """Section 3: normal operation."""
    loaded = load_key_file(write(tmp_path, saved), OWNER, password)
    assert private_der(loaded) == private_der(signing_keys[OWNER])


def test_the_header_fields_are_at_the_specified_positions(saved):
    """DS-3: magic, client id and iteration count, big-endian."""
    assert saved[0:12] == b"SECAGG-KF-v1"
    assert saved[12] == OWNER
    assert int.from_bytes(saved[13:17], "big") == 600_000


def test_the_file_decrypts_by_hand_with_the_first_33_bytes_as_associated_data(
    saved, signing_keys, password
):
    """DS-3: AES-256-GCM of the PKCS#8 DER key under the PBKDF2 key."""
    salt, nonce, ciphertext = saved[17:33], saved[33:45], saved[45:]
    key = derive_key(password, salt, 600_000)
    plaintext = AESGCM(key).decrypt(nonce, ciphertext, saved[:33])  # raises if the tag is wrong
    assert plaintext == private_der(signing_keys[OWNER])


def test_the_file_has_no_bytes_beyond_the_specified_fields(saved, signing_keys):
    """DS-3: 45 header and nonce bytes, the ciphertext, and a 16-byte tag."""
    assert len(saved) == 45 + len(private_der(signing_keys[OWNER])) + 16


def test_a_key_file_built_by_hand_loads(tmp_path, signing_keys, password):
    """DS-3: load reads the specified format. This also shows that the builder is correct."""
    content = build_key_file(private_der(signing_keys[OWNER]), password)
    loaded = load_key_file(write(tmp_path, content), OWNER, password)
    assert private_der(loaded) == private_der(signing_keys[OWNER])


def test_the_password_is_encoded_as_utf8(tmp_path, signing_keys):
    """Section 3: the key derivation takes the password as UTF-8."""
    password = secrets.token_urlsafe(16) + "\u00e9\u0634"
    content = build_key_file(private_der(signing_keys[OWNER]), password)
    loaded = load_key_file(write(tmp_path, content), OWNER, password)
    assert private_der(loaded) == private_der(signing_keys[OWNER])


def test_two_saves_use_a_new_salt_and_a_new_nonce(tmp_path, saved, signing_keys, password):
    """DS-3: salt and nonce are random and new on every write."""
    path = tmp_path / "again.key"
    save_key_file(path, signing_keys[OWNER], OWNER, password)
    again = path.read_bytes()
    assert again[17:33] != saved[17:33]
    assert again[33:45] != saved[33:45]
    assert again[45:] != saved[45:]


def test_the_key_file_is_readable_only_by_its_owner(tmp_path, signing_keys, password):
    """DS-4: mode 0600."""
    path = tmp_path / "client.key"
    save_key_file(path, signing_keys[OWNER], OWNER, password)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


def test_overwriting_a_file_that_others_can_read_ends_with_mode_0600(
    tmp_path, signing_keys, password
):
    """DS-4: mode 0600 holds even if the path already existed with a wider mode."""
    path = tmp_path / "client.key"
    path.write_bytes(b"old content")
    path.chmod(0o644)
    save_key_file(path, signing_keys[OWNER], OWNER, password)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


# --- wrong password, wrong client, weak header


def test_a_wrong_password_is_rejected(tmp_path, saved):
    """Section 13, key file: wrong password."""
    with pytest.raises(KeyFileError):
        load_key_file(write(tmp_path, saved), OWNER, secrets.token_urlsafe(16))


def test_a_file_loaded_as_another_client_is_rejected(tmp_path, saved, password):
    """Section 3: password and tag are correct here, so only the id check can reject the file."""
    with pytest.raises(KeyFileError):
        load_key_file(write(tmp_path, saved), 3, password)


def test_an_iteration_count_below_600000_is_rejected(tmp_path, signing_keys, password):
    """Section 3: the tag is correct for this header, so only the iteration rule can reject it."""
    content = build_key_file(private_der(signing_keys[OWNER]), password, iterations=599_999)
    with pytest.raises(KeyFileError):
        load_key_file(write(tmp_path, content), OWNER, password)


def test_an_iteration_count_above_600000_is_accepted(tmp_path, signing_keys, password):
    """Section 3: the rule is "not below 600,000", and the count is read from the file."""
    content = build_key_file(private_der(signing_keys[OWNER]), password, iterations=600_001)
    loaded = load_key_file(write(tmp_path, content), OWNER, password)
    assert private_der(loaded) == private_der(signing_keys[OWNER])


def test_another_magic_value_is_rejected(tmp_path, signing_keys, password):
    """Section 3: the tag is correct for this header, so only the magic check can reject it."""
    content = build_key_file(private_der(signing_keys[OWNER]), password, magic=b"SECAGG-KF-v2")
    with pytest.raises(KeyFileError):
        load_key_file(write(tmp_path, content), OWNER, password)


def test_an_authentic_file_that_holds_no_private_key_is_rejected(tmp_path, password):
    """Section 3: every failure is a KeyFileError, also after a correct decryption."""
    content = build_key_file(b"this is not a private key", password)
    with pytest.raises(KeyFileError):
        load_key_file(write(tmp_path, content), OWNER, password)


# --- one changed bit in each field

# One position inside each field. In the iteration field the lowest bit is flipped:
# 600000 becomes 600001, which passes the iteration rule, so the tag must reject it.
FIELD_POSITIONS = {
    "magic": 0,
    "client id": 12,
    "iterations": 16,
    "salt": 17,
    "nonce": 33,
    "ciphertext": 45,
    "tag": -1,
}


@pytest.mark.parametrize("field", FIELD_POSITIONS)
def test_one_changed_bit_in_any_field_is_rejected(tmp_path, saved, password, field):
    """Section 13, key file: one changed byte in each field."""
    changed = flip_bit(saved, FIELD_POSITIONS[field])
    with pytest.raises(KeyFileError):
        load_key_file(write(tmp_path, changed), OWNER, password)


def test_a_relabelled_client_id_is_caught_by_the_tag(tmp_path, saved, password):
    """Section 3: the id is changed from 2 to 3 and loaded as 3, so the id check passes."""
    changed = flip_bit(saved, 12)
    assert changed[12] == 3
    with pytest.raises(KeyFileError):
        load_key_file(write(tmp_path, changed), 3, password)


def test_wrong_password_and_changed_bytes_give_the_same_error_text(tmp_path, saved, password):
    """Section 3: a wrong password or a changed byte ends in one error."""
    wrong_password = error_text(write(tmp_path, saved), OWNER, secrets.token_urlsafe(16))
    for field in ("iterations", "salt", "nonce", "ciphertext", "tag"):
        changed = write(tmp_path, flip_bit(saved, FIELD_POSITIONS[field]))
        assert error_text(changed, OWNER, password) == wrong_password, field


# --- wrong length


@pytest.mark.parametrize("length", [0, 11, 12, 33, 45, 60])
def test_a_file_too_short_to_hold_every_field_is_rejected(tmp_path, saved, password, length):
    """Section 3: 45 bytes of header and nonce, then at least a 16-byte tag."""
    with pytest.raises(KeyFileError):
        load_key_file(write(tmp_path, saved[:length]), OWNER, password)


def test_a_file_with_the_last_byte_missing_is_rejected(tmp_path, saved, password):
    """Section 3: the tag covers the whole ciphertext."""
    with pytest.raises(KeyFileError):
        load_key_file(write(tmp_path, saved[:-1]), OWNER, password)


def test_a_file_with_an_extra_byte_is_rejected(tmp_path, saved, password):
    """Section 3: nothing may follow the tag."""
    with pytest.raises(KeyFileError):
        load_key_file(write(tmp_path, saved + b"\x00"), OWNER, password)


# --- iteration limits


def test_a_key_file_with_the_highest_allowed_iteration_count_loads(
    tmp_path, signing_keys, password
):
    """Section 3: iterations from 600,000 to 6,000,000, the upper end included."""
    highest = getattr(params, "PBKDF2_MAX_ITERATIONS", 6_000_000)
    assert highest == 6_000_000
    content = build_key_file(private_der(signing_keys[OWNER]), password, iterations=highest)
    loaded = load_key_file(write(tmp_path, content), OWNER, password)
    assert private_der(loaded) == private_der(signing_keys[OWNER])


@pytest.mark.parametrize("iterations", [599_999, 6_000_001])
def test_an_iteration_count_just_outside_the_range_is_named_in_the_error(
    tmp_path, signing_keys, password, iterations
):
    """Section 3: iterations from 600,000 to 6,000,000; the tag is correct for this header."""
    content = build_key_file(private_der(signing_keys[OWNER]), password, iterations=iterations)
    with pytest.raises(KeyFileError, match="iteration count out of range"):
        load_key_file(write(tmp_path, content), OWNER, password)


def test_a_huge_iteration_count_is_rejected_without_deriving_a_key(tmp_path, password):
    """Section 3: the limit is checked before the count is used."""
    header = MAGIC + bytes([OWNER]) + (2**31).to_bytes(4, "big") + secrets.token_bytes(16)
    content = header + secrets.token_bytes(12 + 100)
    path = write(tmp_path, content)
    started = time.monotonic()
    with pytest.raises(KeyFileError, match="iteration count out of range"):
        load_key_file(path, OWNER, password)
    assert time.monotonic() - started < 1.0


# --- unusable passwords, paths and contents


def test_a_password_that_cannot_be_encoded_is_not_carried_in_the_error(
    tmp_path, saved, signing_keys
):
    """Section 3: the password is UTF-8 text; it must not travel inside an exception."""
    password = "abc\udcff"
    with pytest.raises(KeyFileError) as from_save:
        save_key_file(tmp_path / "new.key", signing_keys[OWNER], OWNER, password)
    with pytest.raises(KeyFileError) as from_load:
        load_key_file(write(tmp_path, saved), OWNER, password)
    for caught in (from_save, from_load):
        assert caught.value.__cause__ is None
        assert caught.value.__context__ is None


@pytest.mark.parametrize("name", ["missing.key", "nul\x00byte.key"], ids=["missing", "nul-byte"])
def test_a_path_that_cannot_be_read_is_a_key_file_error(tmp_path, password, name):
    """Section 3: a key file that cannot be read ends in KeyFileError."""
    with pytest.raises(KeyFileError):
        load_key_file(str(tmp_path / name), OWNER, password)


def test_an_authentic_file_whose_plaintext_is_not_a_key_is_a_key_file_error(tmp_path, password):
    """Section 3: a correct tag does not make the content a private key."""
    content = build_key_file(b"not a key", password, iterations=600_000)
    with pytest.raises(KeyFileError):
        load_key_file(write(tmp_path, content), OWNER, password)


# --- writing the file


def test_the_mode_is_0600_even_without_any_chmod_call(
    tmp_path, signing_keys, password, monkeypatch
):
    """DS-4: mode 0600 comes from how the file is created, not from a later change."""
    existing = tmp_path / "existing.key"
    existing.write_bytes(b"old content")
    existing.chmod(0o644)
    monkeypatch.setattr(os, "fchmod", lambda *args, **kwargs: None)
    monkeypatch.setattr(os, "chmod", lambda *args, **kwargs: None)
    old_umask = os.umask(0)
    try:
        for path in (tmp_path / "new.key", existing):
            save_key_file(path, signing_keys[OWNER], OWNER, password)
            assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    finally:
        os.umask(old_umask)


def test_a_failed_overwrite_leaves_the_original_file_and_nothing_else(
    tmp_path, signing_keys, password, monkeypatch
):
    """DS-3: a key file is replaced as a whole or not at all."""
    path = tmp_path / "client.key"
    save_key_file(path, signing_keys[OWNER], OWNER, password)
    original = path.read_bytes()

    def fail(*args, **kwargs):
        raise OSError("simulated write failure")

    with monkeypatch.context() as patch:
        patch.setattr(os, "fsync", fail)
        patch.setattr(os, "replace", fail)
        with pytest.raises((OSError, KeyFileError)):
            save_key_file(path, signing_keys[3], OWNER, password)

    assert path.read_bytes() == original
    loaded = load_key_file(path, OWNER, password)
    assert private_der(loaded) == private_der(signing_keys[OWNER])
    assert list(tmp_path.iterdir()) == [path]


# --- the server's key file (id 0)


@pytest.fixture(scope="module")
def server_saved(tmp_path_factory, outsider_key, password):
    """The bytes of one key file written by save_key_file with the server's id."""
    path = tmp_path_factory.mktemp("server-key") / "server.key"
    save_key_file(path, outsider_key, params.SERVER_ID, password)
    return path.read_bytes()


def test_a_key_file_saved_with_the_server_id_loads_again(
    tmp_path, server_saved, outsider_key, password
):
    """Interfaces, keys on disk: save_key_file and load_key_file accept the id 0."""
    assert params.SERVER_ID == 0
    assert server_saved[12] == 0
    loaded = load_key_file(write(tmp_path, server_saved), params.SERVER_ID, password)
    assert private_der(loaded) == private_der(outsider_key)


def test_the_servers_key_file_does_not_load_as_a_client(tmp_path, server_saved, password):
    """Design section 3: the id in the file must equal the expected id."""
    with pytest.raises(KeyFileError):
        load_key_file(write(tmp_path, server_saved), 1, password)


def test_a_clients_key_file_does_not_load_as_the_server(tmp_path, saved, password):
    """Design section 3: the id in the file must equal the expected id."""
    with pytest.raises(KeyFileError):
        load_key_file(write(tmp_path, saved), params.SERVER_ID, password)
