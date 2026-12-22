"""Checks the Diffie-Hellman group constants (design specification, section 2)."""
import secrets

from secagg.group15 import G, P, Q


def arctan_of_inverse(x, one):
    """arctan(1/x) as an integer scaled by `one`: 1/x - 1/(3 x^3) + 1/(5 x^5) - ..."""
    power = one // x
    total = power
    divisor = 1
    sign = 1
    while power > 0:
        power //= x * x
        divisor += 2
        sign = -sign
        total += sign * (power // divisor)
    return total


def floor_of_pi_times_two_to_the(bits):
    """floor(2^bits * pi), from Machin's formula pi = 16 arctan(1/5) - 4 arctan(1/239)."""
    guard_bits = 128  # the rounding errors of about 1300 terms stay far below this
    one = 1 << (bits + guard_bits)
    pi = 16 * arctan_of_inverse(5, one) - 4 * arctan_of_inverse(239, one)
    return pi >> guard_bits


def is_probably_prime(n, rounds=16):
    """Miller-Rabin with random bases. A composite passes with probability at most 4^-rounds."""
    if n < 4:
        return n in (2, 3)
    if n % 2 == 0:
        return False
    odd_part = n - 1
    twos = 0
    while odd_part % 2 == 0:
        odd_part //= 2
        twos += 1
    for _ in range(rounds):
        base = 2 + secrets.randbelow(n - 3)
        x = pow(base, odd_part, n)
        if x in (1, n - 1):
            continue
        for _ in range(twos - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def test_the_pi_helper_gives_the_known_first_bits_of_pi():
    """Checks the helper itself: pi in hexadecimal starts 3.243F6A8885A308D3."""
    assert floor_of_pi_times_two_to_the(64) == 0x3243F6A8885A308D3


def test_the_miller_rabin_helper_tells_primes_from_composites():
    """Checks the helper itself, including the Carmichael number 561."""
    assert is_probably_prime(2**127 - 1)
    assert not is_probably_prime(561)
    assert not is_probably_prime((2**127 - 1) * (2**89 - 1))


def test_the_prime_equals_the_formula_of_rfc_3526():
    """Section 2, library facts: p is rebuilt from the formula in the RFC."""
    pi_part = floor_of_pi_times_two_to_the(2942)
    assert P == 2**3072 - 2**3008 - 1 + 2**64 * (pi_part + 1690314)


def test_the_prime_has_3072_bits():
    """Section 2: group 15 is the 3072-bit group."""
    assert P.bit_length() == 3072


def test_p_is_prime():
    """Section 2: p is prime."""
    assert is_probably_prime(P)


def test_q_is_half_of_p_minus_one_and_is_prime():
    """Section 2: p is a safe prime."""
    assert Q == (P - 1) // 2
    assert is_probably_prime(Q)


def test_the_generator_is_two():
    """Section 2: g = 2."""
    assert G == 2


def test_the_generator_has_order_q():
    """Section 2: 2^q = 1 mod p. As q is prime and 2 != 1, the order is exactly q."""
    assert pow(2, Q, P) == 1
