---
title: "Diffie-Hellman key agreement"
description: "How two clients agree on a secret while the server listens, with small numbers and with the real ones."
---

**What it is.** A method by which two parties compute a common secret over a public channel ([Diffie and Hellman, 1976](/docs/project/references.html#diffie1976)). **What it does here.** It gives every pair of clients a fresh shared secret in every round, although the server relays and reads every message.

## How it works

Everybody knows a prime $p$ and a generator $g$.

1. Client 1 picks a secret number $a$ and publishes $A = g^a \bmod p$.
2. Client 2 picks a secret number $b$ and publishes $B = g^b \bmod p$.
3. Client 1 computes $B^a$, client 2 computes $A^b$.

Both get the same number, because the order of the exponents does not matter:

$$
s = B^a = \left(g^b\right)^a = g^{ab} = \left(g^a\right)^b = A^b \pmod p .
$$

<figure><img src="/figures/key-exchange.svg" width="400" height="222" alt="Client 1 has the private number 6 and sends 18. Client 2 has the private number 9 and sends 6. The server relays both. Client 1 computes 6 to the power 6 modulo 23, client 2 computes 18 to the power 9 modulo 23, and both get 12." loading="lazy"><figcaption>The exchange with p = 23 and g = 2. The server sees 18 and 6, and not the 12.</figcaption></figure>

The server sees $p$, $g$, 18 and 6. To find 12 it would need $a$ or $b$, a [discrete logarithm](/docs/crypto/modular-arithmetic.html). With $p = 23$ a table does it. With the real $p$ nobody knows how. That computing $g^{ab}$ from $g^a$ and $g^b$ is infeasible is called the *Diffie-Hellman assumption*.

## Why this mechanism

The alternative is to choose a random key and encrypt it under the partner's RSA key. Then an RSA key stolen *later* would open every round that somebody had recorded. With Diffie-Hellman, each client makes new keys in every round and erases them afterwards. The long-term key only signs, so stealing it later opens nothing old. This property is called *forward secrecy*. Fresh keys also give every round new masks, which [counter mode](/docs/crypto/aes-ctr.html) needs.

## The parameters

| Parameter | Value | Why |
|---|---|---|
| Group | Group 15 of RFC 3526 ([RFC 3526](/docs/project/references.html#rfc3526)) | Published and examined. Making a group of one's own is slow and easy to get wrong |
| Prime $p$ | 3,072 bits, a safe prime | About 128 bits of strength; 2,048 bits would give 112 ([SP 800-57](/docs/project/references.html#sp80057)) |
| Generator $g$ | 2 | Part of the group. Its order is the prime $q = (p-1)/2$ |
| Public value | 384 bytes, padded with zeros on the left | A fixed width, so that every message has one possible length |
| Secret | 384 bytes | Goes into [HKDF](/docs/crypto/hkdf.html) and is never used directly |

The prime is not random. RFC 3526 defines it by a formula with the digits of $\pi$, so that everyone can see that nobody chose it for a hidden weakness:

$$
p = 2^{3072} - 2^{3008} - 1 + 2^{64} \left( \left\lfloor 2^{2942}\, \pi \right\rfloor + 1690314 \right).
$$

It is a constant in the code. A test rebuilds it from this formula and checks that $p$ and $q$ are prime, so a typing error could not go unnoticed.

## Why not elliptic curves?

A public value on Curve25519 has 32 bytes ([RFC 7748](/docs/project/references.html#rfc7748)), ours has 384, for about the same strength. A product should use curves, and the library has marked the finite-field variant as deprecated. This project prefers it for one reason: it can be explained and checked down to the arithmetic, as on this page. The price is small here. The larger values are negligible next to a round message of 203,656 bytes, and a key generation and an exchange each take about 0.7 ms.

## What a client checks

**The range.** A public value $y$ is accepted only if $2 \le y \le p - 2$. The values 0, 1 and $p-1$ are poisonous, because the "secret" would be known to everybody:

| Received value | Shared "secret" |
|---|---|
| 0 | always 0 |
| 1 | always 1 |
| $p - 1 \equiv -1$ | 1 or $p-1$ |

**The signature.** Diffie-Hellman alone does not say *who* sent a value. The server could answer each client with a value of its own, agree on one secret with client 1 and another with client 2, and read everything in between:

$$
\text{client 1} \;\xleftrightarrow{\;g^{a s}\;}\; \text{server} \;\xleftrightarrow{\;g^{b s}\;}\; \text{client 2}
$$

This is the *man-in-the-middle* attack, and here the man in the middle is the relay itself. So every public value is [signed](/docs/crypto/rsa-pss.html), together with the round number and the identifier of the client.

**What is not checked.** The full test $y^q \equiv 1 \pmod p$ would show that a value lies in the large subgroup. It costs about 0.1 s per value in Python and is left out on purpose: clients are assumed to be honest, and each signs its own value.

## In code

```python
def decode_public_value(pub: bytes) -> int:
    if len(pub) != DH_BYTES:
        raise ProtocolError("a DH public value has the wrong length")
    y = int.from_bytes(pub, "big")
    if not 2 <= y <= P - 2:
        raise ProtocolError("a DH public value is out of range")
    return y
```

The library picks the private exponent with about 275 bits, not 3,072. This is normal for a safe-prime group: twice the security strength is enough, and it makes the exchange fast.
