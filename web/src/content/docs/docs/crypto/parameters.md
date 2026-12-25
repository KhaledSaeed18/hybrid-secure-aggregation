---
title: "All parameters in one place"
description: "Mechanisms, standards, sizes and the strength of the whole."
---

| Mechanism | Standard | Parameters | Purpose | Objective |
|---|---|---|---|---|
| [Diffie-Hellman](/docs/crypto/diffie-hellman.html) | RFC 3526 | Group 15, 3072 bits, generator 2 | Shared secret for each pair | Confidentiality |
| [RSA-PSS](/docs/crypto/rsa-pss.html) | RFC 8017 | 3072 bits, $e = 65537$, SHA-256, 32-byte salt | Sign key values, fingerprints and survivor lists | Authentication, integrity |
| [SHA-256](/docs/crypto/sha-256.html) | FIPS 180-4 | 256-bit output | Fingerprints, key-list hash | Integrity |
| [HKDF](/docs/crypto/hkdf.html) | RFC 5869 | HMAC-SHA-256, no salt, 32-byte output | Mask, self-mask and share-channel keys | Confidentiality |
| [AES-CTR](/docs/crypto/aes-ctr.html) | FIPS 197, SP 800-38A | 256-bit key, zero counter block | Mask for the update | Confidentiality |
| [PBKDF2](/docs/crypto/key-files.html) | RFC 8018 | HMAC-SHA-256, 600,000 iterations, 16-byte salt | File key from the password | Confidentiality |
| [AES-GCM](/docs/crypto/key-files.html) | SP 800-38D | 256-bit key, 12-byte nonce, 16-byte tag | Encrypt the private key file; encrypt shares in a round | Confidentiality, integrity |
| [Shamir sharing](/docs/crypto/shamir.html) | Shamir 1979 | 3 of 5 ($t$ of $n$), modulo $q = (p-1)/2$, 384-byte shares | Rebuild the round secret of a lost client | Confidentiality |

Non-repudiation is missing from the table on purpose. The basic protocol does not claim it. The [evidence](/docs/extensions/evidence.html) extension adds it in one narrow form.

## Numbers of the protocol

| Name | Value | Why |
|---|---|---|
| Clients $n$ | 3 to 7, default 5 | [The limits explained](/docs/protocol/clients.html) |
| Modulus $R$ | $2^{32}$ | One mask element is four keystream bytes, without bias |
| Scale $F$ | $2^{24}$ | Precision of about $6 \cdot 10^{-8}$ |
| Clip $C$ | 16 | Keeps the sum of seven clients below $2^{31}$ |
| Parameters $D$ | 25,450 | The smallest network that shows the attack |
| Local steps | 1 to 10, default 1 | Enough to see an effect, with a wide margin against overflow |
| Largest weight accepted | $10^6$ | Training can never overflow, whatever the picture |
| Learning rate | 0 to 1, default 0.1 | |
| Time limit | 10 s for each step; 30 s after an upload with recovery | |
| Largest frame | 16 MiB | Refused before any memory is reserved |

The fixed values and the limits are in the client's own code, and no message can change them. Within the limits, the server chooses the learning rate and the number of local steps. The number of clients comes from the client's own roster.

## Strength

The strength of a mechanism is given in bits: 128 bits mean that the best known attack needs about $2^{128}$ steps.

| Part | About |
|---|---|
| Diffie-Hellman, 3072 bits | 128 bits |
| RSA, 3072 bits | 128 bits |
| SHA-256, collisions | 128 bits |
| AES-256 | 256 bits |
| Key files | as strong as the password |

A chain is as strong as its weakest link, so the protocol has about **128 bits**. AES-256 adds margin but does not raise the whole. The key files are the exception: their strength depends on what somebody typed.

A large quantum computer would break Diffie-Hellman and RSA. AES-256 and SHA-256 would only lose part of their strength.
