---
title: "RSA signatures with PSS"
description: "How a client proves that a value is its own, and why the padding matters."
---

**What it is.** A digital signature is made with a private key and checked with the public key. **What it does here.** It proves which client a Diffie-Hellman value or a fingerprint comes from. In the extensions it also signs the server's round messages and the list of survivors.

## The arithmetic of RSA

RSA ([Rivest et al., 1978](/docs/project/references.html#rsa1978)) uses the product $N = P Q$ of two secret primes. One chooses a public exponent $e$ and computes the private exponent $d$ as the inverse of $e$ modulo $(P-1)(Q-1)$. Then for every $m$

$$
\left(m^{d}\right)^{e} \equiv m \pmod N .
$$

Only the owner of $d$ can compute $s = m^d$. Everybody can check $s^e = m$.

**With small numbers.** $P = 61$ and $Q = 53$ give $N = 3233$ and $(P-1)(Q-1) = 3120$. With $e = 17$, the inverse is $d = 2753$. The signature on 65 is $65^{2753} \bmod 3233 = 588$, and the check gives $588^{17} \bmod 3233 = 65$.

To sign a number of one's own choice, the only practical way known is to find $d$, and that is as hard as factoring $N$. For 3233 that is easy. For a modulus of 3,072 bits it is far out of reach.

## Why the bare formula is not enough

"Textbook" RSA signs the bare number, and its structure can be used against it.

- **Forging backwards.** Choose any $s$ and compute $m = s^e$. Now $s$ is a valid signature on $m$, without the private key. The message is not of your choice, but it is a forgery.
- **Multiplying.** The signature on 65 is 588 and the signature on 10 is 969. Their product is $588 \cdot 969 \equiv 764 \pmod{3233}$, which is the valid signature on $65 \cdot 10 = 650$. Two signatures give a third for free.

So one never signs a number. One signs a *padded hash*, in which no such structure survives.

## PSS

The *probabilistic signature scheme* pads like this:

1. Hash the message: $h_m = \text{SHA-256}(M)$.
2. Draw a random *salt* of 32 bytes.
3. Hash eight zero bytes, $h_m$ and the salt together: this is $H$.
4. Stretch $H$ to the needed length with *MGF1*, a simple function that hashes $H$ with a counter, and use it to cover a block that contains the salt.
5. Sign the number made of the covered block, $H$ and the final byte `0xbc`.

The verifier undoes the RSA step, uncovers the salt, and repeats the hash of step 3. If one bit of the message is different, everything is.

**Why PSS and not the older PKCS #1 v1.5 padding.** No practical attack on that signature scheme itself is known, but it is deterministic, and for a long time it had no comparable proof. RFC 8017 requires PSS for new applications ([RFC 8017](/docs/project/references.html#rfc8017)). PSS has a security proof that ties forgery to the RSA problem, with the hash function modelled as random ([Bellare and Rogaway, 1996](/docs/project/references.html#bellare1996)). Because of the salt, signing one message twice gives two different signatures. This surprised the project once: a tool compared signatures to see whether the server had treated all clients alike, and [accused an honest server](/docs/testing/defects.html).

## Why signatures and not MACs

A *message authentication code* is much faster, but both sides need a shared key. Before the key exchange the clients have none: creating one is the purpose of the exchange. And one signature can be checked by all other clients, and later by a [third party](/docs/extensions/evidence.html), with one public key.

## The parameters

| Parameter | Value | Why |
|---|---|---|
| Modulus | 3,072 bits | About 128 bits of strength ([SP 800-57](/docs/project/references.html#sp80057)), the same as the Diffie-Hellman group. A larger one would not help, because the group would remain the weaker part |
| Public exponent | 65537 | The common choice: verification stays fast, without the risks of very small exponents |
| Hash | SHA-256, also in MGF1 | Matches the strength of the modulus |
| Salt | 32 bytes, random | The length of the hash output |
| Signature | 384 bytes | The length of the modulus |

Signing takes 1.8 ms, verifying 0.06 ms. Small public exponents make verification cheap, which suits a protocol where every signature is made once and checked by every client.

## What exactly is signed

Every signed message begins with a text label that names its purpose, followed by fields of fixed width:

| Label | Then | Signed by |
|---|---|---|
| `secagg/kex/v1` | round, client id, public value | client, in the key advert |
| `secagg/fp/v1` | round, client id, fingerprint $h$, key-list hash $T$ | client, [defence B](/docs/attack/defence-b.html) |
| `secagg/model/v1` | round, $T$, $h$ | server, [evidence](/docs/extensions/evidence.html) |
| `secagg/kex2/v1` | round, client id, both public values | client, with [recovery](/docs/extensions/recovery.html) |
| `secagg/alive/v1` | round, $T$, survivor flags | client, with recovery |

The label is called *domain separation*. A signature made for one purpose can never be presented as a signature for another, because the signed bytes begin differently.

And the verifier never signs off what the sender *claims*. It builds the expected bytes itself, from its own round number and the position in the list, and checks the signature against those. [Why this matters](/docs/implementation/critical-code.html).
