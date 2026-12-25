---
title: "Technologies"
description: "What the program is built with, and where the library ends and our own code begins."
---

The program is written in Python and was developed with version 3.15. Python stays close to the notation of the protocol, so the code can be compared with the design line by line. It is slower than a compiled language, but the heavy operations run in compiled libraries. Its main drawback is that secrets cannot be wiped reliably from memory.

## Libraries

| Package | Version | Use |
|---|---|---|
| `cryptography` ([cryptography](/docs/project/references.html#pyca)) | 51.0.1 | RSA, Diffie-Hellman, HKDF, AES, PBKDF2 |
| `numpy` ([NumPy](/docs/project/references.html#numpy)) | 2.5.5 | The model, the updates and the arithmetic on masked vectors |
| `pytest` ([pytest](/docs/project/references.html#pytest)) | 9.2.0 | Automated tests |
| `matplotlib` ([Matplotlib](/docs/project/references.html#matplotlib)) | 3.11.2 | Optional plot of the loss curves |

All versions are pinned exactly. One reason is specific to this project: the `cryptography` library marks Diffie-Hellman over prime fields as deprecated, so a later release may remove it.

The web site is built with Astro and its documentation theme Starlight. Nothing of that is needed to run the protocol.

## Where the library ends

| Mechanism | The library does | Our code does |
|---|---|---|
| Diffie-Hellman | Creates private exponents, computes the powers | Supplies the prime of group 15, checks the range of public values, checks that the secret has 384 bytes |
| RSA-PSS | Creates keys, signs, verifies | Fixes all parameters, builds the exact bytes to sign, refuses keys of another size or exponent |
| HKDF | Extract and expand | Builds the context string that binds a key to its round, its pair and its fingerprint |
| AES-CTR | Encrypts blocks | Encrypts zeros to obtain the keystream, reads it as integers, adds or subtracts it |
| AES-GCM, PBKDF2 | Encrypts, authenticates, derives the key | Defines the file format, protects the header, limits the iteration count; for shares, chooses the nonce and the associated data |
| Secret sharing | Nothing; the random numbers come from Python's `secrets` module | Splits, checks and rebuilds the secrets, compares surplus shares |

SHA-256 comes from the Python standard library when it is used directly.

We did not write our own versions of the ciphers, the signatures, the key agreement or the key derivation. The one exception is [Shamir secret sharing](/docs/crypto/shamir.html), which the library does not offer. We also took no code from a federated learning framework: masking, aggregation, the attacks and the defences are our own.
