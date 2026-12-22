"""Shamir secret sharing over the integers modulo q (specification, section 12b).

A secret is the constant term of a random polynomial of degree 2. Three points fix such a
polynomial, so any three shares give the secret. With two shares every secret is still
possible, and all are equally likely.

q = (p - 1) / 2 is prime, so every number except 0 has an inverse modulo q, which the
interpolation needs. It is also the order of the generator, so a DH exponent may be reduced
modulo q before it is shared: 2^(x mod q) = 2^x modulo p.
"""

import secrets

from secagg.errors import ProtocolError
from secagg.group15 import Q
from secagg.params import CLIENT_IDS, SHARE_BYTES, THRESHOLD


def split(secret: int) -> dict[int, bytes]:
    """Return one share of 384 bytes for each client: the value of the polynomial at its id."""
    if not 0 <= secret < Q:
        raise ValueError("the secret must be a number from 0 to q - 1")
    # Uniform below q, zero included. Any smaller range would tell something about the secret.
    coefficients = [secret] + [secrets.randbelow(Q) for _ in range(THRESHOLD - 1)]
    shares = {}
    for x in CLIENT_IDS:  # never 0: the value at 0 is the secret itself
        value = sum(c * x**power for power, c in enumerate(coefficients)) % Q
        shares[x] = value.to_bytes(SHARE_BYTES, "big")
    return shares


def check_share(share: bytes) -> int:
    """Return a received share as a number. ProtocolError unless it is 384 bytes and below q."""
    if len(share) != SHARE_BYTES:
        raise ProtocolError("a share has the wrong length")
    value = int.from_bytes(share, "big")
    if value >= Q:
        raise ProtocolError("a share is out of range")
    return value


def combine(shares: dict[int, bytes]) -> int:
    """Rebuild the secret from at least three shares, given by client id.

    DS-22: three shares fix the polynomial, and every further share must lie on it. With
    exactly three there is nothing to compare, so the caller must check the secret itself.
    ValueError: too few shares or a wrong id. ProtocolError: a share that cannot be right.
    """
    if len(shares) < THRESHOLD or not set(shares) <= set(CLIENT_IDS):
        raise ValueError(f"at least {THRESHOLD} shares of clients 1 to 5 are needed")
    points = [(x, check_share(shares[x])) for x in sorted(shares)]
    base, further = points[:THRESHOLD], points[THRESHOLD:]
    for x, y in further:
        if _value_at(base, x) != y:
            raise ProtocolError("the shares do not belong to one secret")
    return _value_at(base, 0)


def _value_at(points: list[tuple[int, int]], at: int) -> int:
    """Evaluate the polynomial through the points (Lagrange interpolation modulo q)."""
    total = 0
    for x_i, y_i in points:
        numerator, denominator = 1, 1
        for x_j, _ in points:
            if x_j != x_i:
                numerator = numerator * (at - x_j) % Q
                denominator = denominator * (x_i - x_j) % Q
        total += y_i * numerator * pow(denominator, -1, Q)
    return total % Q
