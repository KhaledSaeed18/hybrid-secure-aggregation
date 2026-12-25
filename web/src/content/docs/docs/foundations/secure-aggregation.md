---
title: "Secure aggregation"
description: "How a server can add numbers that it cannot read: masks that cancel in the sum."
---

*Secure aggregation* is a cryptographic protocol that gives the server the sum of all updates and nothing else ([Bonawitz et al., 2017](/docs/project/references.html#bonawitz2017)). There are several ways to build it. This project uses *pairwise masking*, because it needs only standard mechanisms and because every step can be followed by hand.

## The idea

Every pair of clients shares a secret random number, the *mask*. The client with the smaller identifier adds the mask to its value. The other one subtracts it. All arithmetic is done modulo a fixed number $R$: after every step only the remainder of the division by $R$ is kept.

Three clients with the private values 5, 10 and 20 work modulo 100. Their masks are 40 (clients 1 and 2), 75 (clients 1 and 3) and 90 (clients 2 and 3).

<figure><img src="/figures/pair-masks.svg" width="400" height="214" alt="A triangle of three clients. The masks 40, 75 and 90 stand on the edges. The clients send 20, 60 and 55, and the server computes 135, which is 35 modulo 100." loading="lazy"><figcaption>Every edge is a mask that only two clients know.</figcaption></figure>

| Client | Private value | Masking | Sent to the server |
|---|---|---|---|
| 1 | 5 | 5 + 40 + 75 = 120 | 20 |
| 2 | 10 | 10 − 40 + 90 = 60 | 60 |
| 3 | 20 | 20 − 75 − 90 = −145 | 55 |
| Sum | 35 | the masks cancel | 135 = 35 (mod 100) |

## In formulas

Let $q_i$ be the private value of client $i$ and $m_{ij} = m_{ji}$ the mask of the pair $\{i, j\}$. Client $i$ sends

$$
y_i \;=\; q_i + \sum_{j > i} m_{ij} - \sum_{j < i} m_{ij} \pmod R .
$$

**Why the masks cancel.** Add up all $y_i$. The mask $m_{ij}$ with $i < j$ appears exactly twice: once with a plus, in $y_i$, and once with a minus, in $y_j$. So

$$
\sum_{i=1}^{n} y_i \;=\; \sum_{i=1}^{n} q_i + \sum_{i<j} \left( m_{ij} - m_{ij} \right) \;=\; \sum_{i=1}^{n} q_i \pmod R .
$$

**Why a single $y_i$ says nothing.** A mask is uniform: each of the $R$ values is equally likely. If $m$ is uniform and independent of $q$, then $q + m \bmod R$ is uniform too, whatever $q$ is. Suppose the server sees 20 from client 1. Then for *every* private value from 0 to 99 there is exactly one total of masks that explains it, and all are equally likely. This is the argument of the *one-time pad*, with addition in place of XOR.

**Why part of the sum says nothing either.** If the server adds only $y_1$ and $y_2$, the mask $m_{12}$ disappears, but $+m_{13}$ and $+m_{23}$ remain. Client 3 has the counterpart, and its upload is missing. Only the sum of *all* clients is free of masks.

## Why modulo?

Without the modulus the trick would leak. If masks were ordinary numbers from 0 to 99, a client that sends 180 must have had a large value or large masks, and the server would learn something. Modulo $R$ there is no "large": the numbers lie on a circle, and adding a uniform amount lands everywhere with the same chance.

The project uses $R = 2^{32}$. Then one mask element is exactly four bytes, and the processor does the arithmetic by itself, because 32-bit integers wrap around at $2^{32}$.

## From one number to a whole update

An update is a list of 25,450 real numbers. Three things have to be added to the idea:

- Real numbers must become integers. [Fixed-point encoding](/docs/protocol/encoding.html) does this, and it must make sure that the sum never wraps around.
- Every position needs a mask of its own, so a mask is a *vector* of 25,450 numbers.
- Each round needs new masks. If client $i$ used the same mask twice, the server could subtract the two uploads: $y_i - y_i' = q_i - q_i'$, and the difference of the two updates would be in the open.

## Two problems remain

1. **Agreement.** Each pair needs a fresh secret in every round, although the clients can talk only through the server, which reads and can change everything.
2. **Length.** The mask must be as long as the update: 101,800 bytes for every pair and round.

*Asymmetric* cryptography solves the first problem, *symmetric* cryptography the second. That is why the system is [hybrid](/docs/crypto/overview.html).

But first, the bad news: all of this can work exactly as described, and [the server can still read an update](/docs/foundations/model-inconsistency.html).
