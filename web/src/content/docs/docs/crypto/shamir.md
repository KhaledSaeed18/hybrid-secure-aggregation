---
title: "Shamir secret sharing"
description: "Splitting a secret so that any three of five can rebuild it and two know nothing."
---

**What it is.** A way to split a secret into *shares* so that a chosen number of them rebuilds it, and fewer reveal nothing ([Shamir, 1979](/docs/project/references.html#shamir1979)). **What it does here.** It belongs to the optional [recovery](/docs/extensions/recovery.html). If a client disappears in the middle of a round, somebody must be able to rebuild its round secret, but no single party may hold it.

## The idea: curves through points

Two points fix a line. Three points fix a parabola. In general, $t$ points fix a polynomial of degree $t-1$, and $t-1$ points do not.

So hide the secret as the constant term of a polynomial whose other coefficients are random. Give each client one point of the curve.

<figure><img src="/figures/polynomial.svg" width="400" height="196" alt="On the left, three points lie on one parabola, which meets the vertical axis at the secret 5. On the right, only two points are known and many parabolas pass through them, each with another secret." loading="lazy"><figcaption>Three shares fix the curve. With two, a curve exists for every secret.</figcaption></figure>

$$
f(x) = \underbrace{S}_{\text{secret}} + a_1 x + a_2 x^2 \pmod q, \qquad \text{share of client } j = f(j) .
$$

The point $x = 0$ is never given away, because $f(0) = S$.

## By hand

Modulo 17, let the secret be 5 and the polynomial $f(x) = 5 + 3x + 2x^2$.

| Client $j$ | 1 | 2 | 3 | 4 | 5 |
|---|---|---|---|---|---|
| Share $f(j)$ | 10 | 2 | 15 | 15 | 2 |

**Rebuilding.** Lagrange interpolation writes the value at 0 as a weighted sum of any three shares:

$$
f(0) = \sum_{i} f(i) \cdot \lambda_i, \qquad \lambda_i = \prod_{j \ne i} \frac{0 - j}{i - j} \pmod q .
$$

For clients 1, 2 and 3 the weights are $\lambda = (3, -3, 1)$, so

$$
3 \cdot 10 - 3 \cdot 2 + 1 \cdot 15 = 39 \equiv 5 \pmod{17} .
$$

**Two shares reveal nothing.** Suppose you know $f(1) = 10$ and $f(2) = 2$. Then $S = 3 \cdot 10 - 3 \cdot 2 + f(3) = 24 + f(3)$. For each of the 17 possible values of $f(3)$ you get another $S$, and all 17 are equally likely. This holds against any computing power: the secrecy does not depend on a hard problem, so this step adds no new assumption.

## Why this mechanism

Giving a copy of the secret to one other client would let the loss of that client block recovery. Splitting the secret into parts that are all needed would fail when any holder is missing. A threshold scheme tolerates both.

## The threshold

$$
t = \max\!\left(3,\ \left\lfloor \tfrac{n}{2} \right\rfloor + 1\right)
$$

| Clients $n$ | More than half | Threshold $t$ | May be missing, $n - t$ | Signatures for two different lists, $2t$ |
|---|---|---|---|---|
| 3 | 2, too few | 3 | 0 | 6 of 3: impossible |
| 4 | 3 | 3 | 1 | 6 of 4: impossible |
| 5 | 3 | 3 | 2 | 6 of 5: impossible |
| 6 | 4 | 4 | 2 | 8 of 6: impossible |
| 7 | 4 | 4 | 3 | 8 of 7: impossible |

- **More than half, $2t > n$.** Two different lists of survivors can then not both be signed by $t$ clients, if every client signs one list only. The server cannot get both secrets of one client. [The argument](/docs/extensions/recovery.html). This is the threshold of the original protocol for a server that no client helps ([Bonawitz et al., 2017](/docs/project/references.html#bonawitz2017)).
- **Never fewer than three.** The server obtains the sum over the clients that $t$ of them have signed for. So $t$ is the smallest crowd it can choose, and a threshold of 2 would allow the sum of only two updates.

With three clients nobody may be missing, so recovery could never help. The program refuses it there.

## The parameters

The arithmetic is modulo $q = (p-1)/2$, the prime that comes with the [Diffie-Hellman group](/docs/crypto/diffie-hellman.html). The generator 2 has order $q$, so a private exponent can be reduced modulo $q$ before it is shared, and $2^{x \bmod q} = 2^x$ still holds. No second large prime has to be chosen and justified. A share has 384 bytes.

The coefficients are uniform from 0 to $q-1$, **zero included**. Excluding zero would look tidier and would leak: some secrets would become impossible for a given pair of shares.

## A check for free

$t$ shares fix the polynomial. If more arrive, each further share must lie on the same curve. The server checks this, and a damaged share usually ends the round instead of giving a wrong secret. With exactly $t$ shares there is nothing to compare. For a rebuilt private exponent there is still another check: $2^x \bmod p$ must equal the public value that the client had signed.

The library has no secret sharing, so this is the one mechanism that the project implements itself: 72 lines in `shamir.py`.
