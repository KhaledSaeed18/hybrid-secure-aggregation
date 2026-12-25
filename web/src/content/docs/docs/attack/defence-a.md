---
title: "Defence A: masks bound to the message"
description: "If two clients received different messages, their masks no longer cancel."
---

**The idea in one sentence:** put the fingerprint of the received message into the recipe of every mask.

<figure><img src="/figures/defences.svg" width="400" height="296" alt="Defence A puts the fingerprint into the mask key, so masks between clients with different messages do not cancel and the sum is noise. Defence B compares signed fingerprints first, and no client uploads." loading="lazy"><figcaption>The two defences use the same fingerprint in different ways.</figcaption></figure>

## How it works

Each client adds its own fingerprint $h_i$ to the [HKDF](/docs/crypto/hkdf.html) context of its mask keys:

$$
k_{ij} = \text{HKDF}\big( s_{ij},\; \dots \,\Vert\, \texttt{0x01} \,\Vert\, h_i \big) .
$$

- Two clients with the **same** message have the same secret and the same fingerprint. They derive the same key, and their masks cancel as before.
- Two clients with **different** messages derive unrelated keys. One adds a mask, the other subtracts a different one.

## What the server gets

In the attack with target 1, the masks among clients 2 to 5 cancel, because these four received equal messages. The four masks between the target and the others do not:

$$
\sum_i y_i \;=\; \sum_i q_i + \sum_{j=2}^{5} \big( m_{1j} - m'_{1j} \big) .
$$

Here $m_{1j}$ was made with the target's fingerprint and $m'_{1j}$ with the other one. The server knows neither, so it cannot remove the remainder. Four differences of unknown uniform numbers are a uniform number, and the sum is noise at every position.

The server's own way out would be two different messages with the same fingerprint. That is a [collision of SHA-256](/docs/crypto/sha-256.html).

## In code

Defence A is little more than one line:

```python
if fingerprint is None:
    info += b"\x00"
else:
    info += b"\x01" + fingerprint
```

## What it guarantees, and what not

**Guaranteed:** a sum over inconsistent messages is useless to the server. With [recovery](/docs/extensions/recovery.html) on, this holds for the clients that remain in the sum. The defence needs no additional message and no signature. There is nothing for the server to withhold.

**Not guaranteed:** detection. All clients upload, the round completes, and everybody receives a meaningless result. Nobody knows that an attack took place.

## How it differs from the paper

The paper puts the received parameters into the function that generates the masks. This project puts a hash of the *whole* round message into the key derivation. That covers the training settings as well as the weights, and it rests on the collision resistance of SHA-256.
