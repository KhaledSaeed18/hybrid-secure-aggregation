"""Secret sharing (design specification, section 12b, "Shares" and DS-22)."""
import itertools
import secrets

import pytest

from secagg import shamir
from secagg.errors import ProtocolError
from secagg.group15 import G, P, Q
from secagg.shamir import check_share, combine, split

IDS = (1, 2, 3, 4, 5)
SECRETS = [0, 1, 2**256 - 1, Q - 1, 0x1234567890ABCDEF << 200]


def pick(shares, ids):
    return {i: shares[i] for i in ids}


def add_one(share):
    """Another number below q, so only the comparison of shares can notice it."""
    return ((int.from_bytes(share, "big") + 1) % Q).to_bytes(384, "big")


def test_the_generator_has_order_q():
    """Section 12b: reducing an exponent modulo q loses nothing."""
    assert pow(G, Q, P) == 1
    x = 3 * Q + 12345
    assert pow(G, x, P) == pow(G, x % Q, P)


@pytest.mark.parametrize("secret", SECRETS)
def test_every_set_of_three_or_more_shares_gives_the_secret(secret):
    """Section 12b, threshold: any three of five."""
    shares = split(secret)
    assert set(shares) == set(IDS)
    assert all(len(share) == 384 for share in shares.values())
    for size in (3, 4, 5):
        for ids in itertools.combinations(IDS, size):
            assert combine(pick(shares, ids)) == secret


def test_the_share_of_client_j_is_the_value_of_the_polynomial_at_j(monkeypatch):
    """Section 12b: degree 2, the secret as constant term. The coefficients are fixed here."""
    values = iter([7, 11])
    monkeypatch.setattr(shamir.secrets, "randbelow", lambda bound: next(values))
    shares = split(5)
    assert {i: int.from_bytes(s, "big") for i, s in shares.items()} == {
        i: 5 + 7 * i + 11 * i * i for i in IDS}


def test_the_coefficients_are_drawn_below_q_with_zero_allowed(monkeypatch):
    """Section 12b: uniform in 0 .. q-1. With both at zero every share is the secret."""
    bounds = []
    monkeypatch.setattr(shamir.secrets, "randbelow", lambda bound: bounds.append(bound) or 0)
    shares = split(9)
    assert bounds == [Q, Q]
    assert combine(shares) == 9


def test_two_shares_fit_every_secret():
    """Section 12b: two shares reveal nothing. For any other secret there is a third share."""
    shares = split(secrets.randbelow(Q))
    for guess in (0, 42):
        points = [(0, guess), (1, int.from_bytes(shares[1], "big")),
                  (2, int.from_bytes(shares[2], "big"))]
        third = shamir._value_at(points, 3).to_bytes(384, "big")
        assert combine({1: shares[1], 2: shares[2], 3: third}) == guess


def test_two_splits_of_one_secret_give_different_shares():
    """Section 12b: the polynomial is random."""
    assert split(1)[1] != split(1)[1]


@pytest.mark.parametrize("ids", [(), (1,), (1, 2)])
def test_too_few_shares_are_refused(ids):
    """Section 12b, threshold."""
    with pytest.raises(ValueError):
        combine(pick(split(1), ids))


@pytest.mark.parametrize("wrong_id", [0, 6])
def test_a_share_of_an_unknown_client_is_refused(wrong_id):
    """The value at 0 would be the secret itself."""
    shares = split(1)
    with pytest.raises(ValueError):
        combine({1: shares[1], 2: shares[2], wrong_id: shares[3]})


@pytest.mark.parametrize("changed", IDS)
@pytest.mark.parametrize("size", [4, 5])
def test_one_changed_share_among_more_than_three_is_noticed(changed, size):
    """DS-22: every further share must lie on the same polynomial."""
    ids = [i for i in IDS if i == changed or i != (changed % 5) + 1] if size == 4 else IDS
    shares = pick(split(77), ids)
    assert combine(shares) == 77
    shares[changed] = add_one(shares[changed])
    with pytest.raises(ProtocolError):
        combine(shares)


@pytest.mark.parametrize("secret", [-1, Q])
def test_a_secret_outside_the_field_is_refused(secret):
    """Section 12b: integers modulo q."""
    with pytest.raises(ValueError):
        split(secret)


@pytest.mark.parametrize("share", [Q.to_bytes(384, "big"), b"\xff" * 384, bytes(383), bytes(385)])
def test_a_share_that_is_not_a_field_element_is_refused(share):
    """Section 12b: a share that is not below q is rejected."""
    with pytest.raises(ProtocolError):
        check_share(share)
    with pytest.raises(ProtocolError):
        combine(split(1) | {2: share})


def test_the_largest_share_is_accepted():
    """The other side of the limit."""
    assert check_share((Q - 1).to_bytes(384, "big")) == Q - 1
