---
title: "AES-256 in counter mode"
description: "Stretching 32 bytes of key into 25,450 mask numbers."
---

**What it is.** AES ([FIPS 197](/docs/project/references.html#fips197)) is a *block cipher*: with a key, it maps 16 bytes to 16 other bytes, and only the key allows the way back. *Counter mode*, CTR, turns it into a generator of as many random-looking bytes as one likes ([SP 800-38A](/docs/project/references.html#sp80038a)). **What it does here.** It makes the masks.

## AES in short

AES-256 takes a key of 32 bytes and a block of 16 bytes, written as a square of 4 × 4 bytes. It derives 15 round keys from the key and runs 14 rounds. Each round has four simple steps (the last one leaves out the mixing of columns):

- **SubBytes** replaces every byte through a fixed table. This is the only step that is not linear, and without it the cipher could be solved as a system of equations.
- **ShiftRows** shifts the rows by different amounts.
- **MixColumns** mixes the four bytes of each column.
- **AddRoundKey** XORs the round key onto the block.

After a few rounds every output bit depends on every input bit and every key bit. Without the key, AES behaves like a random permutation of all $2^{128}$ blocks. That is an assumption, but one that has stood for more than twenty years of attempts, and processors have special instructions for it.

## Counter mode

Encrypt the numbers 0, 1, 2, … one after another and put the results in a row:

$$
\text{keystream} = \text{AES}_k(0) \,\Vert\, \text{AES}_k(1) \,\Vert\, \text{AES}_k(2) \,\Vert\, \cdots
$$

<figure><img src="/figures/counter-mode.svg" width="400" height="186" alt="The counters 0, 1, 2 up to 6,362 are each encrypted with AES-256 under the key k. The 16-byte results form a keystream of 101,800 bytes, read as 25,450 words." loading="lazy"><figcaption>Counter mode as a mask generator.</figcaption></figure>

Normally one XORs this keystream onto a text to encrypt it. Here the keystream *is* the product. An update has 25,450 numbers of 4 bytes, so the mask needs 101,800 bytes: 6,362 full blocks and half of another one. Read as unsigned integers of 32 bits, big-endian, these bytes are the mask vector $m$.

```python
encryptor = Cipher(algorithms.AES(key), modes.CTR(CTR_INITIAL_BLOCK)).encryptor()
keystream = encryptor.update(bytes(ELEMENT_BYTES * length)) + encryptor.finalize()
return np.frombuffer(keystream, dtype=">u4").astype(np.uint32)
```

Encrypting zeros gives the plain keystream, since XOR with zero changes nothing.

## Why counter mode and nothing else

| Alternative | Why not |
|---|---|
| ECB mode | Equal input blocks give equal output blocks: repeated masks |
| CBC mode | Made to encrypt data; adds a chaining that is not needed |
| GCM | Adds an authentication tag, but a tag cannot survive the addition of masked updates at the server |
| An ordinary random generator, as in simulations | Predictable: a few outputs reveal the rest |

Four keystream bytes give a uniform number modulo $2^{32}$, so the masks have no bias.

## The rule that must not be broken

A counter block must never repeat under one key. If it does, two messages share a keystream. For the masks this would mean

$$
(q + m) - (q' + m) = q - q',
$$

and the difference of two updates lies open.

The project starts the counter at **zero every time**. That looks like an invitation to disaster and is safe for one reason only: every key makes exactly one vector and is never used again. New Diffie-Hellman keys in every round and the round number in [HKDF](/docs/crypto/hkdf.html) ensure it. The design writes this down as a rule of its own, DS-9.

## Key size and strength

256 bits equal the output of HKDF with SHA-256. This adds margin, but it does not raise the strength of the protocol above the 128 bits of the asymmetric parts.

Because the masks come from AES and not from coin flips, they hide the updates *computationally*. A true one-time pad would be safe against unlimited computing power. These masks are safe against everyone who can break neither AES nor the key agreement and the key derivation before it.
