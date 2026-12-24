"""Encrypted storage of the RSA private key (specification, section 3).

DS-3: a private key exists on disk only inside the file written here. Layout:
magic(12) | id(1) | iterations(4) | salt(16) | nonce(12) | ciphertext and tag
The id is that of the client, or 0 for the server's key (section 12a).
"""

import contextlib
import os
import struct

from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from secagg.errors import KeyFileError
from secagg.params import (
    AES_KEY_BYTES,
    GCM_NONCE_BYTES,
    GCM_TAG_BYTES,
    KEYFILE_MAGIC,
    MAX_CLIENTS,
    PBKDF2_ITERATIONS,
    PBKDF2_MAX_ITERATIONS,
    PBKDF2_SALT_BYTES,
    SERVER_ID,
)

# The first four header fields, big-endian without padding. They are the associated data.
_HEADER = struct.Struct(f">{len(KEYFILE_MAGIC)}sBI{PBKDF2_SALT_BYTES}s")
_MIN_FILE_BYTES = _HEADER.size + GCM_NONCE_BYTES + GCM_TAG_BYTES

# One message for a wrong password and for a changed file, so the error does not say which.
_AUTH_FAILED = "authentication failed"


def _encode_password(password: str) -> bytes:
    """Encode the password as UTF-8, or raise KeyFileError if that is not possible.

    A UnicodeEncodeError holds the whole password. Python attaches the error being handled
    to any new one, even with "from None", so ours is raised after the except block ends.
    """
    try:
        encoded = password.encode("utf-8")
    except UnicodeEncodeError:
        encoded = None
    if encoded is None:
        raise KeyFileError("the password cannot be encoded as UTF-8")
    return encoded


def _derive_file_key(password: str, salt: bytes, iterations: int) -> bytes:
    """Turn the password into an AES-256 key.

    PBKDF2 is slow on purpose, so each password guess costs an attacker time. The random
    salt prevents work on one file from being reused on another.
    """
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(), length=AES_KEY_BYTES, salt=salt, iterations=iterations
    )
    return kdf.derive(_encode_password(password))


def _write_private_file(path, content: bytes) -> None:
    """Write the file completely with mode 0600, or leave the old file as it was.

    The content goes to a temporary file in the same directory, because os.replace is
    atomic only inside one file system.
    """
    temporary = os.path.join(os.path.dirname(path), f".keyfile-{os.urandom(8).hex()}.tmp")
    # O_EXCL makes sure the file is new, so it has mode 0600 from the start.
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as file:
            os.fchmod(file.fileno(), 0o600)  # second guard for the mode
            file.write(content)
            file.flush()
            os.fsync(file.fileno())  # the content must be on disk before the old file goes
        os.replace(temporary, path)
    except BaseException:  # also on Ctrl-C, so no temporary file stays behind
        with contextlib.suppress(OSError):
            os.unlink(temporary)
        raise


def save_key_file(path, private_key: rsa.RSAPrivateKey, client_id: int, password: str) -> None:
    """Encrypt the private key under the password and write it with file mode 0600.

    AES-GCM both hides the key and detects changes. The header is associated data, so it
    is readable but cannot be changed without failing the tag. Salt and nonce are new on
    every write, because GCM is broken if a key and nonce pair is ever used twice.
    """
    # Whether a client belongs to a run is the roster's matter; any client id is accepted here.
    if type(client_id) is not int or not 0 <= client_id <= MAX_CLIENTS:
        raise ValueError(f"the id must be 1 to {MAX_CLIENTS}, or {SERVER_ID} for the server")
    # Unencrypted here only because the whole encoding is encrypted by AES-GCM below.
    der = private_key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    salt = os.urandom(PBKDF2_SALT_BYTES)
    nonce = os.urandom(GCM_NONCE_BYTES)
    header = _HEADER.pack(KEYFILE_MAGIC, client_id, PBKDF2_ITERATIONS, salt)
    file_key = _derive_file_key(password, salt, PBKDF2_ITERATIONS)
    ciphertext = AESGCM(file_key).encrypt(nonce, der, header)

    _write_private_file(path, header + nonce + ciphertext)


def load_key_file(path, expected_id: int, password: str) -> rsa.RSAPrivateKey:
    """Read and decrypt a key file. Every failure raises KeyFileError.

    The order of the checks is fixed by section 3: format, client id, iteration count,
    decryption. The caller must still compare the public half with the roster.
    """
    try:
        with open(path, "rb") as file:
            data = file.read()
    except (OSError, ValueError) as error:  # ValueError: the path holds a NUL byte
        raise KeyFileError("cannot read the key file") from error

    if len(data) < _MIN_FILE_BYTES or not data.startswith(KEYFILE_MAGIC):
        raise KeyFileError("not a key file")
    header = data[: _HEADER.size]
    nonce = data[_HEADER.size : _HEADER.size + GCM_NONCE_BYTES]
    ciphertext = data[_HEADER.size + GCM_NONCE_BYTES :]
    _, client_id, iterations, salt = _HEADER.unpack(header)

    if client_id != expected_id:
        raise KeyFileError("the key file belongs to another party")
    if not PBKDF2_ITERATIONS <= iterations <= PBKDF2_MAX_ITERATIONS:
        raise KeyFileError("iteration count out of range")

    file_key = _derive_file_key(password, salt, iterations)
    try:
        der = AESGCM(file_key).decrypt(nonce, ciphertext, header)
    except InvalidTag:
        raise KeyFileError(_AUTH_FAILED) from None

    try:
        private_key = serialization.load_der_private_key(der, password=None)
    except (ValueError, TypeError, UnsupportedAlgorithm):
        raise KeyFileError("the key file does not hold a valid private key") from None
    if not isinstance(private_key, rsa.RSAPrivateKey):
        raise KeyFileError("the key file does not hold an RSA key")
    return private_key
