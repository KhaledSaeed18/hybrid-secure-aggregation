---
title: "The round message and its fingerprint"
description: "Everything that influences what a client computes, in one byte string with one hash."
---

The round message carries the model and all training settings. Both defences rest on its fingerprint, so its format matters more than it seems.

## The layout

| Field | Bytes | Rule on receipt |
|---|---|---|
| Format name | 12 | Must be `SECAGG-RM-v1` |
| Round number | 8 | Must equal the round that was started |
| Number of clients, then their ids | $1 + n$ | Must be the client's own $n$, then 1 to $n$ |
| Inputs, hidden units, outputs | 4 + 4 + 4 | Must be 784, 32, 10 |
| Activation, loss | 1 + 1 | Must be 1 (ReLU) and 1 (cross-entropy) |
| Learning rate | 8 | Finite, from 0 to 1 |
| Local steps | 4 | From 1 to 10 |
| Batch size | 4 | Must be 1 |
| $W_1, b_1, W_2, b_2$ | 8 × 25,450 | Every value finite and at most $10^6$ in size |

With five clients the header has 56 bytes and the weights 203,600, together 203,656.

## The fingerprint

$$
h = \text{SHA-256}(\text{the exact bytes received})
$$

Three details carry the security:

**Hash first, look later.** The client keeps the one byte string it received, hashes it, and parses the *same* bytes. It never encodes the content again. If it hashed its own re-encoding, two different messages could be treated as one, for example two ways of writing the same number.

**One length only.** The length is fixed, so there can be no extra bytes at the end and no missing ones.

**One message only.** The client accepts no second round message in a round. Otherwise the server could let the clients compare fingerprints of one model and then send another.

## Everything or nothing

Hashing only the weights would not be enough. A server could send every client the same weights and give all except the target a **learning rate of zero**. Their updates would vanish while their fingerprints agreed. This is the [second form of the attack](/docs/attack/variants.html).

The design therefore follows one principle:

> Everything that influences what a client computes is either in the round message or a constant in the client's own code.

There is no third place. Not a separate settings message, not a server flag, not a default that a message can change.

## Why the limits on the values

The limits on weights, learning rate and steps look like good manners. They have a purpose: **an abort must never depend on private data.** The server sees who aborts. Suppose it could choose weights so large that training overflows for some pictures and not for others. Then each abort would tell it something about a picture.

With weights up to $10^6$, a learning rate up to 1, at most 10 steps and pixels from 0 to 1, no calculation can leave the range of 64-bit floating-point numbers. The argument is a short calculation. If the largest weight before a step is $M$, then

- every hidden value is at most $784M + M = 785M$;
- the errors $\delta_2$ add up to at most 2 in absolute value, and no element of the gradient is above $785M$;
- so one step gives weights of at most $786M$.

Before the tenth step the weights are at most $786^9 \cdot 10^6 \approx 10^{32}$. The largest value inside a step is then about $10^{69}$. The largest 64-bit number is about $10^{308}$. By this calculation even 51 steps would be safe, and the code checks it when it is loaded, so nobody can raise a limit without noticing.
