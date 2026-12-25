---
title: "Arithmetic on a circle"
description: "Modular arithmetic, inverses, generators and safe primes: the mathematics under most of the protocol."
---

Masks, Diffie-Hellman, RSA and secret sharing all calculate *modulo* a number. This page collects what they need. If you know what a group and a generator are, [skip ahead](/docs/crypto/diffie-hellman.html).

## Remainders

$a \bmod N$ is the remainder of $a$ divided by $N$, a number from 0 to $N-1$. Two numbers with the same remainder are *congruent*, written $a \equiv b \pmod N$. A clock works modulo 12: five hours after ten it is three, because $10 + 5 = 15 \equiv 3 \pmod{12}$.

You may reduce at any point of a calculation with $+$, $-$ and $\times$, and the result stays the same. That is what allows a computer to raise a 900-digit number to a 900-digit power: it reduces after every step and never handles anything much larger than the modulus.

Negative numbers wrap to the top: $-145 \equiv 55 \pmod{100}$, because $-145 + 200 = 55$.

## Division

Dividing by $a$ means multiplying by its *inverse* $a^{-1}$, the number with $a \cdot a^{-1} \equiv 1$. Modulo 17 the inverse of 2 is 9, because $2 \cdot 9 = 18 \equiv 1$. An inverse exists exactly when $a$ and the modulus have no common factor. If the modulus is **prime**, every number except 0 has one. [Secret sharing](/docs/crypto/shamir.html) needs this for its interpolation.

## Powers and generators

Take the prime $p = 23$ and look at the powers of 2:

| $k$ | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| $2^k \bmod 23$ | 1 | 2 | 4 | 8 | 16 | 9 | 18 | 13 | 3 | 6 | 12 | 1 |

After 11 steps the powers return to 1 and repeat. The number 11 is the *order* of 2, and the 11 different values form a *group*: multiply any two of them and you get another one. The number 2 is a *generator* of this group.

Because the powers repeat after 11 steps, an exponent matters only modulo 11:

$$
2^{x} \equiv 2^{\,x \bmod 11} \pmod{23} .
$$

## The hard direction

Computing $2^{9} \bmod 23$ is easy. Finding the $x$ with $2^x \equiv 6 \pmod{23}$ means searching the table. This is the *discrete logarithm*. For $p = 23$ a table is enough. For a prime with 3,072 bits no known method finishes, on all computers of the world together, in any useful time. Note how jumpy the table is: neighbouring exponents give values that look unrelated, so there is no "warmer, colder".

## Safe primes

The example was chosen with care. $p = 23$ is a *safe prime*: $q = (p-1)/2 = 11$ is prime as well. The size of a subgroup must divide $p - 1 = 2q$, so the only possible sizes are 1, 2, $q$ and $2q$. Apart from the trivial cases there are no small subgroups into which an attacker could push a calculation to make it guessable.

The real system has the same structure, only larger. $p$ is a safe prime with 3,072 bits, $q = (p-1)/2$ is prime, and the generator 2 has order $q$. The project uses $q$ a second time, as the modulus of its [secret sharing](/docs/crypto/shamir.html). Both facts are checked by tests: that $p$ and $q$ are prime, and that $2^q \equiv 1 \pmod p$.

## The other modulus: $2^{32}$

The masks do not need inverses or hard problems. They need only addition, and a modulus that fits the hardware. Modulo $2^{32}$ one element is exactly four bytes, and four random bytes give each of the $2^{32}$ values with the same probability. With a modulus such as 100 or a prime, random bytes would have to be fitted into the range first, and some values would come out slightly more often than others.
