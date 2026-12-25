---
title: "Hybrid encryption for the shares"
description: "The one place where the protocol encrypts data in a round."
---

With [recovery](/docs/extensions/recovery.html) on, clients send each other [shares](/docs/crypto/shamir.html) of their round secrets. The shares travel through the server, and the server must not read them. This is hybrid encryption in the textbook sense: Diffie-Hellman agrees on a key, and a symmetric cipher encrypts the data with it.

## From client $i$ to client $j$

Each client makes a second, separate Diffie-Hellman key pair in every round, the *channel key* $(c_i, C_i)$. Then

$$
k_{i \to j} = \text{HKDF}\!\left( C_j^{\,c_i},\; \text{label} \,\Vert\, r \,\Vert\, i \,\Vert\, j \right),
$$

and AES-256-GCM encrypts the two shares under this key.

<figure><img src="/figures/share-entry.svg" width="400" height="104" alt="An entry has a nonce of 12 bytes, two encrypted shares of 384 bytes each and a tag of 16 bytes. The tag also covers the label, the round, sender, receiver and the hash T, which are not sent." loading="lazy"><figcaption>One encrypted entry. A client sends one to each of the others.</figcaption></figure>

- **One key, one message.** Sender and receiver stand in the derivation in this order, so the two directions of a pair have different keys. The channel keys are new in every round.
- **A random nonce anyway.** With a key that is used once, even a fixed nonce would be safe. A random one costs nothing.
- **Bound to its place.** The associated data names the round, both ends and the key-list hash $T$. If the server moves an entry to another pair, another round or another run, the tag fails and the receiver aborts.

## Why GCM here and counter mode for the masks

Nobody adds up encrypted shares. So nothing prevents a tag, and it is needed, because the server relays the entries and could change them. Masked updates are added by the server, and no tag survives an addition.

## Why a second key pair

It would be simpler to use one Diffie-Hellman key for the masks and for the channel. That would be a serious mistake. When a client is lost, the server *rebuilds its mask key* on purpose, to remove its masks. If the same key had protected the channel, the server could now also open every share that this client had received or sent. From the shares it sent, the server could rebuild its seed as well. With both secrets it could unmask an upload of this client that arrives late, which is exactly what the [self mask](/docs/extensions/recovery.html) should prevent. The channel key is never shared and never rebuilt.

## A side effect

A tag that verifies proves that the sender holds the same $T$, and so the same list of keys. After a client has opened all entries, it knows that everybody agrees on who takes part, even with defence B off. A client therefore opens all entries *before* it sends a fingerprint or an update.
