---
title: "HKDF key derivation"
description: "From a large structured secret to a uniform key that is bound to its purpose."
---

**What it is.** HKDF is a *key derivation function* built from HMAC ([RFC 5869](/docs/project/references.html#rfc5869); [Krawczyk, 2010](/docs/project/references.html#krawczyk2010)). **What it does here.** It turns the Diffie-Hellman secret into an AES key, and it binds this key to a round, a pair of clients and, with defence A, the message that a client received.

## Why it is needed

A Diffie-Hellman secret is an element of a group: a number of 384 bytes with mathematical structure. AES wants 32 bytes that look like the result of 256 coin flips. Cutting 32 bytes out of the secret would have no justification. A plain hash would shorten it, but offers no standard way to add context. HKDF does both, and its design has been analysed for exactly this kind of input.

## Two steps

<figure><img src="/figures/hkdf.svg" width="400" height="150" alt="The secret goes through the extract step and becomes a uniform key called prk. The expand step combines prk with the info field and gives the 32-byte mask key." loading="lazy"><figcaption>HKDF first condenses the secret, then expands it with a context.</figcaption></figure>

**Extract** condenses the input into one uniform key:

$$
\text{prk} = \text{HMAC}(\text{salt},\; s) .
$$

**Expand** produces output that depends on a context string called *info*:

$$
k = \text{HMAC}(\text{prk},\; \text{info} \,\Vert\, \texttt{0x01}) .
$$

One HMAC gives 32 bytes, which is exactly one AES-256 key, so one step of expansion is enough. The byte `0x01` counts the steps.

There is no salt. RFC 5869 allows this and then uses 32 zero bytes, and the input already has high entropy.

## The info field

The info field is not secret. It says what the key is *for*, and any change in it gives an unrelated key.

| Part | Bytes | Why |
|---|---|---|
| Label `secagg/mask/v1` | 14 | The key cannot be confused with one for another purpose |
| Round number $r$ | 8 | Each round has its own keys |
| Smaller client id | 1 | Both clients build the same bytes, whoever computes |
| Larger client id | 1 | |
| Flag: defence A on or off | 1 | Keys made with and without the defence are different |
| Fingerprint $h$, only with defence A | 32 | The key depends on the message received |

Every field has a fixed width, so two different contexts can never give the same string.

## Seeing it work

These values come from the real code, with an artificial secret instead of a real one. The pair is always clients 1 and 2.

| What changes | First bytes of the key | First mask numbers |
|---|---|---|
| Round 1, fingerprint $h_1$ | `23c2be4d…` | 4185740997, 3079336060, … |
| The same, computed by client 2 | `23c2be4d…` | 4185740997, 3079336060, … |
| Another fingerprint $h_2$ | `af39d4d4…` | 742310040, 124148058, … |
| Defence A off | `876268b4…` | 1611848916, 3302842980, … |
| Round 2 | `2e84af8c…` | 1724340215, 3071611119, … |

The second row is why the masks cancel. The third row is [defence A](/docs/attack/defence-a.html).

## All uses in the protocol

| Key | Secret | Label |
|---|---|---|
| Mask key | Diffie-Hellman secret of the pair | `secagg/mask/v1` |
| Self-mask key (recovery) | The client's random seed | `secagg/self/v1` |
| Share-channel key (recovery) | Secret of the second Diffie-Hellman exchange | `secagg/share/v1` |

For the share channel the ids are *not* sorted: sender first, then receiver. The two directions of a pair then have different keys, and every key encrypts one message only.
