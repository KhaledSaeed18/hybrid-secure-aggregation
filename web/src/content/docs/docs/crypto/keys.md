---
title: "The life of every key"
description: "Where each key comes from, where it lives, and when it is gone."
---

A strong algorithm does not help if its keys are handled badly.

| Key | Generation | Exchange | Storage | End of life |
|---|---|---|---|---|
| RSA signing key | Setup script, once per client | Public half in a list on each client's disk | [Encrypted key file](/docs/crypto/key-files.html) | Replaced by a new setup |
| Diffie-Hellman key | New in every round; with recovery a second one for the share channel | Public half, signed, through the server | Memory only | Dropped when the round ends or aborts |
| Mask key | HKDF, one per pair and round | Never sent | Memory only | Dropped after the mask is made |
| Self-mask seed (recovery) | 32 random bytes in every round | Only as encrypted shares | Memory only | Dropped with the round |
| Share-channel key (recovery) | HKDF, one per direction and round | Never sent | Memory only | Dropped when the shares are open |
| File key | PBKDF2 from the password | Never sent | Never stored | Dropped after use |

## Generation

RSA and Diffie-Hellman keys come from the `cryptography` library ([cryptography](/docs/project/references.html#pyca)). Salts, nonces and seeds come from the random generator of the operating system. No key is derived from a fixed seed. The fixed seeds in the project belong to the starting model and to the tests.

## Exchange: the roster

Without recovery, only public values travel over the network. With recovery, shares of two round secrets travel as well, encrypted from client to client.

The *roster* is the list of the public signing keys of all clients. A client reads it from its own disk and **never** accepts it from the network, because a server that supplies the keys could pose as any client. The setup script writes it in advance. It stands in for the certificates and the key infrastructure that a real deployment would need.

The roster is also where a client learns [how many clients there are](/docs/protocol/clients.html).

## One key, one job

- The RSA key only signs. It never encrypts.
- With recovery, the key that makes masks [never protects the share channel](/docs/crypto/share-channel.html).
- Every mask key makes one vector, and every channel key encrypts one message.

When a client loads its key, it checks that the public half matches its own entry in the roster.

## Erasure

At the end of every round, completed or aborted, the client drops its Diffie-Hellman keys and everything derived from them. Someone who steals the signing key later cannot use it to recompute old masks.

There is one restriction. Python cannot overwrite the memory of these objects. The program removes all references to them, which is as much as the language allows. Copies may remain in memory until it is used again.
