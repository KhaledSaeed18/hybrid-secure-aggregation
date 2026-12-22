"""Encrypted storage of the RSA private key (specification, section 3).

DS-3: a private key exists on disk only inside the file written here. Layout:
magic(12) | client id(1) | iterations(4) | salt(16) | nonce(12) | ciphertext and tag
"""

import os
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from secagg.errors import KeyFileError
from secagg.params import (
    AES_KEY_BYTES,
    CLIENT_IDS,
    GCM_NONCE_BYTES,
    GCM_TAG_BYTES,
    KEYFILE_MAGIC,
    PBKDF2_ITERATIONS,
    PBKDF2_SALT_BYTES,
)

# The first four header fields, big-endian without padding. They are the associated data.
_HEADER = struct.Struct(f">{len(KEYFILE_MAGIC)}sBI{PBKDF2_SALT_BYTES}s")
_MIN_FILE_BYTES = _HEADER.size + GCM_NONCE_BYTES + GCM_TAG_BYTES

# The iteration count is read before the tag can be checked. Without an upper limit, a
# changed count could keep the program busy for minutes or crash the library (from 2^31).
_MAX_ITERATIONS = 10 * PBKDF2_ITERATIONS

# One message for a wrong password and for a changed file, so the error does not say which.
_AUTH_FAILED = "authentication failed"


def _derive_file_key(password: str, salt: bytes, iterations: int) -> bytes:
    """Turn the password into an AES-256 key.

    PBKDF2 is slow on purpose, so each password guess costs an attacker time. The random
    salt prevents work on one file from being reused on another.
    """
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(), length=AES_KEY_BYTES, salt=salt, iterations=iterations
    )
    return kdf.derive(password.encode("utf-8"))


def save_key_file(path, private_key: rsa.RSAPrivateKey, client_id: int, password: str) -> None:
    """Encrypt the private key under the password and write it with file mode 0600.

    AES-GCM both hides the key and detects changes. The header is associated data, so it
    is readable but cannot be changed without failing the tag. Salt and nonce are new on
    every write, because GCM is broken if a key and nonce pair is ever used twice.
    """
    if client_id not in CLIENT_IDS:
        raise ValueError("client id must be 1 to 5")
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

    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "wb") as file:
        # The mode given to os.open is ignored if the file already existed.
        os.fchmod(file.fileno(), 0o600)
        file.write(header + nonce + ciphertext)


def load_key_file(path, expected_id: int, password: str) -> rsa.RSAPrivateKey:
    """Read and decrypt a key file. Every failure raises KeyFileError.

    The order of the checks is fixed by section 3: format, client id, iteration count,
    decryption. The caller must still compare the public half with the roster.
    """
    try:
        with open(path, "rb") as file:
            data = file.read()
    except OSError as error:
        raise KeyFileError("cannot read the key file") from error

    if len(data) < _MIN_FILE_BYTES or not data.startswith(KEYFILE_MAGIC):
        raise KeyFileError("not a key file")
    header = data[: _HEADER.size]
    nonce = data[_HEADER.size : _HEADER.size + GCM_NONCE_BYTES]
    ciphertext = data[_HEADER.size + GCM_NONCE_BYTES :]
    _, client_id, iterations, salt = _HEADER.unpack(header)

    if client_id != expected_id:
        raise KeyFileError("the key file belongs to another client")
    if iterations < PBKDF2_ITERATIONS:
        raise KeyFileError("the iteration count is too low")
    if iterations > _MAX_ITERATIONS:
        raise KeyFileError(_AUTH_FAILED)

    file_key = _derive_file_key(password, salt, iterations)
    try:
        der = AESGCM(file_key).decrypt(nonce, ciphertext, header)
    except InvalidTag:
        raise KeyFileError(_AUTH_FAILED) from None

    try:
        private_key = serialization.load_der_private_key(der, password=None)
    except ValueError:
        raise KeyFileError("the key file does not hold a valid private key") from None
    if not isinstance(private_key, rsa.RSAPrivateKey):
        raise KeyFileError("the key file does not hold an RSA key")
    return private_key
