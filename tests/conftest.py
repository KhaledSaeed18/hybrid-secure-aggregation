"""Shared fixtures: RSA signing keys and the roster.

The keys are generated once per test run because each one takes about 0.2 s.
They come straight from the cryptography library, not from the code under test.
"""
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa


def new_rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


@pytest.fixture(scope="session")
def signing_keys():
    """The private signing keys of the five clients, by client id."""
    return {client_id: new_rsa_key() for client_id in (1, 2, 3, 4, 5)}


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
