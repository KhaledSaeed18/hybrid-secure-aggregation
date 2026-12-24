"""Secret sharing (design specification, section 12b, "Shares" and DS-22)."""
import itertools
import secrets

import pytest

from secagg import shamir
from secagg.errors import ProtocolError
from secagg.group15 import G, P, Q
from secagg.shamir import check_share, combine, split
from secagg.cohort import Cohort

FIVE = Cohort(5)  # the default number of clients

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
    shares = split(secret, FIVE)
    assert set(shares) == set(IDS)
    assert all(len(share) == 384 for share in shares.values())
    for size in (3, 4, 5):
        for ids in itertools.combinations(IDS, size):
            assert combine(pick(shares, ids), FIVE) == secret


def test_the_share_of_client_j_is_the_value_of_the_polynomial_at_j(monkeypatch):
    """Section 12b: degree 2, the secret as constant term. The coefficients are fixed here."""
    values = iter([7, 11])
    monkeypatch.setattr(shamir.secrets, "randbelow", lambda bound: next(values))
    shares = split(5, FIVE)
    assert {i: int.from_bytes(s, "big") for i, s in shares.items()} == {
        i: 5 + 7 * i + 11 * i * i for i in IDS}


def test_the_coefficients_are_drawn_below_q_with_zero_allowed(monkeypatch):
    """Section 12b: uniform in 0 .. q-1. With both at zero every share is the secret."""
    bounds = []
    monkeypatch.setattr(shamir.secrets, "randbelow", lambda bound: bounds.append(bound) or 0)
    shares = split(9, FIVE)
    assert bounds == [Q, Q]
    assert combine(shares, FIVE) == 9


def test_two_shares_fit_every_secret():
    """Section 12b: two shares reveal nothing. For any other secret there is a third share."""
    shares = split(secrets.randbelow(Q), FIVE)
    for guess in (0, 42):
        points = [(0, guess), (1, int.from_bytes(shares[1], "big")),
                  (2, int.from_bytes(shares[2], "big"))]
        third = shamir._value_at(points, 3).to_bytes(384, "big")
        assert combine({1: shares[1], 2: shares[2], 3: third}, FIVE) == guess


def test_two_splits_of_one_secret_give_different_shares():
    """Section 12b: the polynomial is random."""
    assert split(1, FIVE)[1] != split(1, FIVE)[1]


@pytest.mark.parametrize("ids", [(), (1,), (1, 2)])
def test_too_few_shares_are_refused(ids):
    """Section 12b, threshold."""
    with pytest.raises(ValueError):
        combine(pick(split(1, FIVE), ids), FIVE)


@pytest.mark.parametrize("wrong_id", [0, 6])
def test_a_share_of_an_unknown_client_is_refused(wrong_id):
    """The value at 0 would be the secret itself."""
    shares = split(1, FIVE)
    with pytest.raises(ValueError):
        combine({1: shares[1], 2: shares[2], wrong_id: shares[3]}, FIVE)


@pytest.mark.parametrize("changed", IDS)
@pytest.mark.parametrize("size", [4, 5])
def test_one_changed_share_among_more_than_three_is_noticed(changed, size):
    """DS-22: every further share must lie on the same polynomial."""
    ids = [i for i in IDS if i == changed or i != (changed % 5) + 1] if size == 4 else IDS
    shares = pick(split(77, FIVE), ids)
    assert combine(shares, FIVE) == 77
    shares[changed] = add_one(shares[changed])
    with pytest.raises(ProtocolError):
        combine(shares, FIVE)


@pytest.mark.parametrize("secret", [-1, Q])
def test_a_secret_outside_the_field_is_refused(secret):
    """Section 12b: integers modulo q."""
    with pytest.raises(ValueError):
        split(secret, FIVE)


@pytest.mark.parametrize("share", [Q.to_bytes(384, "big"), b"\xff" * 384, bytes(383), bytes(385)])
def test_a_share_that_is_not_a_field_element_is_refused(share):
    """Section 12b: a share that is not below q is rejected."""
    with pytest.raises(ProtocolError):
        check_share(share)
    with pytest.raises(ProtocolError):
        combine(split(1, FIVE) | {2: share}, FIVE)


def test_the_largest_share_is_accepted():
    """The other side of the limit."""
    assert check_share((Q - 1).to_bytes(384, "big")) == Q - 1


# --- every number of clients (DS-29)


@pytest.mark.parametrize("n", range(3, 8))
def test_every_set_of_t_to_n_shares_gives_the_secret_for_every_n(n):
    cohort = Cohort(n)
    secret = secrets.randbelow(Q)
    shares = split(secret, cohort)
    assert set(shares) == set(cohort.ids)
    for size in range(cohort.threshold, n + 1):
        for ids in itertools.combinations(cohort.ids, size):
            assert combine(pick(shares, ids), cohort) == secret
    for ids in itertools.combinations(cohort.ids, cohort.threshold - 1):
        with pytest.raises(ValueError):
            combine(pick(shares, ids), cohort)


@pytest.mark.parametrize("n", range(3, 8))
def test_t_minus_1_shares_fit_every_secret_for_every_n(n):
    """t - 1 shares do not determine the secret: for any guess there is a further share."""
    cohort = Cohort(n)
    t = cohort.threshold
    shares = split(secrets.randbelow(Q), cohort)
    known = cohort.ids[: t - 1]
    for guess in (0, 42, Q - 1):
        points = [(0, guess)] + [(i, int.from_bytes(shares[i], "big")) for i in known]
        nxt = cohort.ids[t - 1]
        extra = shamir._value_at(points, nxt).to_bytes(384, "big")
        assert combine(pick(shares, known) | {nxt: extra}, cohort) == guess


@pytest.mark.parametrize("n", range(3, 8))
def test_the_polynomial_has_degree_t_minus_1(monkeypatch, n):
    """t - 1 coefficients are drawn, below q, in order, so five clients draw as before."""
    cohort = Cohort(n)
    bounds = []
    monkeypatch.setattr(shamir.secrets, "randbelow", lambda bound: bounds.append(bound) or 3)
    shares = split(5, cohort)
    assert bounds == [Q] * (cohort.threshold - 1)
    assert {i: int.from_bytes(s, "big") for i, s in shares.items()} == {
        i: 5 + sum(3 * i**k for k in range(1, cohort.threshold)) for i in cohort.ids}


@pytest.mark.parametrize("n", range(4, 8))
def test_one_changed_share_among_more_than_t_is_noticed_for_every_n(n):
    cohort = Cohort(n)
    shares = split(77, cohort)
    for changed in cohort.ids:
        damaged = dict(shares)
        damaged[changed] = add_one(damaged[changed])
        with pytest.raises(ProtocolError):
            combine(damaged, cohort)


@pytest.mark.parametrize("n", range(3, 8))
def test_a_share_of_a_client_outside_the_cohort_is_refused(n):
    cohort = Cohort(n)
    shares = split(1, cohort)
    some = pick(shares, cohort.ids[: cohort.threshold - 1])
    for wrong_id in (0, n + 1):
        with pytest.raises(ValueError):
            combine(some | {wrong_id: shares[1]}, cohort)
