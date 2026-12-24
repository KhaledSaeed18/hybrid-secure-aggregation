"""Long-term RSA signing keys and the roster of public keys (specification, section 3)."""

import base64
import json
from concurrent.futures import ThreadPoolExecutor

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from secagg.cohort import Cohort
from secagg.params import (
    DEFAULT_CLIENTS,
    MAX_CLIENTS,
    PSS_SALT_BYTES,
    RSA_BITS,
    RSA_PUBLIC_EXPONENT,
)

ROSTER_VERSION = 1


def generate_signing_key() -> rsa.RSAPrivateKey:
    """Create a new RSA-3072 key: about 128-bit strength, matching the DH group (section 2)."""
    return rsa.generate_private_key(public_exponent=RSA_PUBLIC_EXPONENT, key_size=RSA_BITS)


def generate_signing_keys(party_ids) -> dict[int, rsa.RSAPrivateKey]:
    """Create one new key for each id. They are made side by side, because each takes long."""
    party_ids = list(party_ids)
    with ThreadPoolExecutor(len(party_ids)) as pool:
        futures = {party_id: pool.submit(generate_signing_key) for party_id in party_ids}
    return {party_id: future.result() for party_id, future in futures.items()}


def _pss() -> padding.PSS:
    """The signature padding of section 2.

    PSS is randomized and has a tight, well-established security proof. It is the padding
    recommended for new RSA signatures (RFC 8017). The salt is as long as the SHA-256 output.
    """
    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=PSS_SALT_BYTES)


def sign(private_key: rsa.RSAPrivateKey, message: bytes) -> bytes:
    """Sign a message with RSA-PSS and SHA-256. The result is always 384 bytes."""
    return private_key.sign(message, _pss(), hashes.SHA256())


def verify(public_key: rsa.RSAPublicKey, message: bytes, signature: bytes) -> bool:
    """Return True only if the signature is valid. A bad signature gives False, never an error."""
    try:
        public_key.verify(signature, message, _pss(), hashes.SHA256())
    except InvalidSignature:
        return False
    return True


def _check_public_key(public_key) -> None:
    """Raise ValueError unless the key is RSA-3072 with e = 65537.

    The size and exponent are fixed, so a weaker key cannot enter through a file.
    """
    if not isinstance(public_key, rsa.RSAPublicKey):
        raise ValueError("not an RSA public key")
    if public_key.key_size != RSA_BITS:
        raise ValueError(f"RSA key must have {RSA_BITS} bits")
    if public_key.public_numbers().e != RSA_PUBLIC_EXPONENT:
        raise ValueError(f"RSA public exponent must be {RSA_PUBLIC_EXPONENT}")


def public_key_to_der(public_key: rsa.RSAPublicKey) -> bytes:
    """Encode a public key as SubjectPublicKeyInfo DER."""
    return public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def public_key_from_der(der: bytes) -> rsa.RSAPublicKey:
    """Decode a public key. Raises ValueError unless it is RSA-3072 with e = 65537."""
    try:
        public_key = serialization.load_der_public_key(der)
    except UnsupportedAlgorithm as error:
        raise ValueError("unsupported public key type") from error
    _check_public_key(public_key)
    return public_key


def _object_without_duplicates(pairs: list) -> dict:
    """Build a JSON object. By default json keeps the last of two equal keys silently."""
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("a roster file must not repeat a key")
    return result


class Roster:
    """The public keys of the clients 1 to n, with n from 3 to 7.

    DS-5: every client reads this from its own disk. It is never accepted from the
    network, because a server that could choose the keys could pose as any client.
    DS-28: it is also where a client takes the number of clients from.
    """

    def __init__(self, keys: dict[int, rsa.RSAPublicKey]):
        """Keep a copy of the keys.

        Raises ValueError unless the ids are exactly 1..n with n from 3 to 7 and all keys
        are different.
        """
        if not all(isinstance(i, int) and not isinstance(i, bool) for i in keys):
            raise ValueError("roster ids must be whole numbers")
        self.cohort = Cohort.of(keys)  # ValueError for a gap, two or eight clients
        for public_key in keys.values():
            _check_public_key(public_key)
        # Two clients with one key could sign for each other. This catches a setup mistake.
        if len({public_key_to_der(public_key) for public_key in keys.values()}) != len(keys):
            raise ValueError("two clients in a roster have the same public key")
        self._keys = dict(keys)

    def public_key(self, client_id: int) -> rsa.RSAPublicKey:
        """Return the public key of one client. Raises KeyError for an id not in the roster."""
        return self._keys[client_id]

    def save(self, path) -> None:
        """Write the roster as JSON. It holds public keys only, so it is not encrypted.

        DS-30: a roster for another number than five states its size, so that a roster that
        has lost an entry is not taken for a smaller one. A roster for five is written as
        before, without the field, so its bytes stay the same.
        """
        clients = {
            str(i): base64.b64encode(public_key_to_der(self._keys[i])).decode("ascii")
            for i in self.cohort.ids
        }
        data = {"version": ROSTER_VERSION, "clients": clients}
        if self.cohort.n != DEFAULT_CLIENTS:
            data["size"] = self.cohort.n
        with open(path, "w", encoding="ascii") as file:
            json.dump(data, file, indent=2)

    @classmethod
    def load(cls, path) -> "Roster":
        """Read a roster file. Raises ValueError if anything in it is malformed."""
        with open(path, "rb") as file:
            content = file.read()
        try:
            # Its decoding errors are ValueErrors.
            data = json.loads(content, object_pairs_hook=_object_without_duplicates)
        except RecursionError:
            raise ValueError("the roster file is nested too deeply") from None
        if not isinstance(data, dict) or set(data) not in (
            {"version", "clients"}, {"version", "clients", "size"}
        ):
            raise ValueError("a roster file must hold 'version', 'clients' and maybe 'size'")
        # In Python True == 1 and 1.0 == 1, so the type is checked too.
        if type(data["version"]) is not int or data["version"] != ROSTER_VERSION:
            raise ValueError("unknown roster version")
        # DS-30: the size is stated for every number but five, and five has only one form.
        if "size" in data:
            size = data["size"]
            if type(size) is not int or size == DEFAULT_CLIENTS:
                raise ValueError("the roster size must be a whole number other than 5")
        else:
            size = DEFAULT_CLIENTS
        try:
            cohort = Cohort(size)
        except ValueError:
            raise ValueError("the roster size must be 3 to 7") from None
        clients = data["clients"]
        if not isinstance(clients, dict) or set(clients) != {str(i) for i in cohort.ids}:
            raise ValueError(
                f"the roster states {size} clients, so it must hold exactly the ids 1 to {size}"
            )
        keys = {}
        for i in cohort.ids:
            text = clients[str(i)]
            if not isinstance(text, str):
                raise ValueError("a roster key must be a base64 string")
            keys[i] = public_key_from_der(base64.b64decode(text, validate=True))
        return cls(keys)

    def __eq__(self, other) -> bool:
        """Two rosters are equal if they have the same ids and every key has the same DER."""
        if not isinstance(other, Roster):
            return NotImplemented
        return self.cohort == other.cohort and all(
            public_key_to_der(self._keys[i]) == public_key_to_der(other._keys[i])
            for i in self.cohort.ids
        )
