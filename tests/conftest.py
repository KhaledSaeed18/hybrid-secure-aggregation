"""Shared fixtures: RSA signing keys and the roster.

The keys are generated once per test run because each one takes about 0.2 s.
They come straight from the cryptography library, not from the code under test.
Seven keys exist, one for each possible client; the default roster has the first five.
"""
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa


def new_rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


@pytest.fixture(scope="session")
def all_signing_keys():
    """Private signing keys for the clients 1 to 7, by client id."""
    return {client_id: new_rsa_key() for client_id in range(1, 8)}


@pytest.fixture(scope="session")
def signing_keys(all_signing_keys):
    """The private signing keys of the five clients of the default roster, by client id."""
    return {client_id: all_signing_keys[client_id] for client_id in (1, 2, 3, 4, 5)}


@pytest.fixture(scope="session")
def outsider_key():
    """A valid RSA-3072 key that belongs to no client."""
    return new_rsa_key()


@pytest.fixture(scope="session")
def public_keys(signing_keys):
    """The five public keys, by client id."""
    return {client_id: key.public_key() for client_id, key in signing_keys.items()}


@pytest.fixture(scope="session")
def roster(public_keys):
    """The roster that every client reads from its own disk."""
    from secagg.identity import Roster

    return Roster(public_keys)


@pytest.fixture(scope="session")
def roster_of(all_signing_keys):
    """Return the roster of the clients 1 to n, n from 3 to 7, made from the shared keys.

    Rosters of different sizes share the keys of their common ids, as after two set-ups that
    kept the old keys: that is what a test of a disagreement about the number needs.
    """
    from secagg.identity import Roster

    def make(n):
        return Roster({i: all_signing_keys[i].public_key() for i in range(1, n + 1)})

    return make
