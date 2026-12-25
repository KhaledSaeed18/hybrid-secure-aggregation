---
title: "How the cryptography fits together"
description: "Two families of mechanisms, one chain, and what would break without each link."
---

The protocol uses eight cryptographic mechanisms. None of them is new, and none was invented here. What matters is how they depend on each other.

## Two families

**Symmetric** cryptography uses one secret key on both sides. It is fast and can process large amounts of data. Its weakness is the beginning: both sides must already share the key.

**Asymmetric** (or public-key) cryptography gives everyone a pair of keys, one private and one public. Two parties that have never met can agree on a secret, and anyone can check a signature. It is slow, and it works on single large numbers rather than on data.

A *hybrid* system lets each family do what the other cannot.

| Family | Mechanism | Role |
|---|---|---|
| Asymmetric | [Diffie-Hellman](/docs/crypto/diffie-hellman.html) key agreement, 3072-bit group, fresh keys in every round | Gives each pair of clients a shared secret over a channel that the server relays and reads |
| Asymmetric | [RSA-3072 signatures](/docs/crypto/rsa-pss.html) with PSS | Authenticates the key agreement values, the fingerprints of defence B and, in the extensions, the server's round messages and the list of surviving clients |
| Symmetric | [AES-256 in counter mode](/docs/crypto/aes-ctr.html), keyed from the shared secret through [HKDF-SHA-256](/docs/crypto/hkdf.html) | Produces the mask that conceals each update |
| Symmetric | [AES-256-GCM](/docs/crypto/key-files.html), keyed from a password through PBKDF2 | Encrypts each private signing key where it is stored |
| Both | [AES-256-GCM](/docs/crypto/share-channel.html), keyed from a second Diffie-Hellman exchange (recovery) | Encrypts the secret shares that clients send to each other through the server |
| Hash | [SHA-256](/docs/crypto/sha-256.html) | Fingerprint of the round message; inside the signatures and both key derivations |
| Secret sharing | [Shamir's scheme](/docs/crypto/shamir.html) (recovery) | Lets the server rebuild one round secret of each client from shares that enough clients release |

## The chain

<figure><img src="/figures/hybrid-pipeline.svg" width="400" height="405" alt="Two clients exchange signed Diffie-Hellman values through the server and compute a shared secret. HKDF turns the secret and a context into a mask key. AES-256 in counter mode expands the key into a mask, which one client adds and the other subtracts." loading="lazy"><figcaption>The hybrid chain, from the signed key exchange to the masked update.</figcaption></figure>

Read the figure from top to bottom:

1. A password opens the key file and releases the client's RSA private key. (This symmetric step comes before the figure begins.)
2. The RSA key signs a fresh Diffie-Hellman public value.
3. The signed exchange gives each pair of clients a shared secret of 384 bytes.
4. HKDF turns the secret into a uniform AES key and binds it to the round, the pair and, with defence A, the fingerprint.
5. AES in counter mode expands 32 bytes of key into 101,800 bytes of mask.
6. One client adds the mask, the other subtracts it.

## Why neither family could do it alone

**Only symmetric.** Every pair of clients would need a secret key delivered in advance over a safe channel. Five clients have $\tfrac{5 \cdot 4}{2} = 10$ pairs, a hundred clients have 4,950. And the channel that they do have runs through the adversary.

**Only asymmetric.** Each client would have to hide 25,450 numbers by slow operations on integers of 3,072 bits. In the hybrid design a client does four Diffie-Hellman computations per round, at about 0.7 ms each, and AES does the bulk work: one mask vector takes about 0.03 ms.

## Where a failure would spread

| If this were missing | then |
|---|---|
| the signatures | the server could place itself inside the key exchange and compute every mask |
| fresh Diffie-Hellman keys | the fixed counter start would become unsafe as soon as a round number came back |
| HKDF | the masks could not be tied to a round, a pair or a fingerprint |
| the key file encryption | a stolen laptop would let somebody sign as the client |

## Built from primitives, not invented

The ciphers, the signatures, the key agreement and the key derivation come from the well-known Python library `cryptography` ([cryptography](/docs/project/references.html#pyca)). A home-made AES or RSA is likely to contain errors that tests do not reveal, for example in its timing. What the project wrote itself is everything *around* them: which bytes are signed, what a key is bound to, what is checked and in which order. As you will see, that is where this protocol is won or lost.

The following pages take the mechanisms one at a time. They begin with the [arithmetic](/docs/crypto/modular-arithmetic.html) that most of them share.
