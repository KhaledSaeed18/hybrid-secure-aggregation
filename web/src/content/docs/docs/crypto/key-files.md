---
title: "Key files: PBKDF2 and AES-256-GCM"
description: "How a private key is stored so that a stolen file does not reveal it."
---

A client's private signing key must survive between runs, so it lies on disk. Whoever has it can sign as this client. The file is therefore encrypted, under a key that is made from a password.

## From a password to a key: PBKDF2

Passwords are short and predictable, and an attacker with the file can try millions of them. PBKDF2 ([RFC 8018](/docs/project/references.html#rfc8018); [SP 800-132](/docs/project/references.html#sp800132)) makes every attempt expensive. It applies HMAC again and again:

$$
U_1 = \text{HMAC}(\text{password},\; \text{salt} \,\Vert\, 1), \qquad
U_{c} = \text{HMAC}(\text{password},\; U_{c-1}), \qquad
K = U_1 \oplus U_2 \oplus \cdots \oplus U_{600000} .
$$

There is no shortcut through the chain. The user waits about 0.1 s once, which nobody notices. An attacker waits for every single guess.

| Parameter | Value | Why |
|---|---|---|
| Function | HMAC-SHA-256 | Uses only mechanisms that the system has anyway |
| Iterations | 600,000 | Recommended by OWASP for this function ([OWASP](/docs/project/references.html#owasp-passwords)) |
| Salt | 16 random bytes, new on every write | Two equal passwords give different keys, and nobody can prepare one table of guesses for all files |
| Output | 32 bytes | One AES-256 key |

Memory-hard functions such as Argon2 resist special hardware better. PBKDF2 was chosen because it is a NIST recommendation and rests on HMAC alone. No function rescues a weak password: the minimum of 8 characters is a low barrier.

## Encrypting and protecting: GCM

*Galois/Counter Mode* ([SP 800-38D](/docs/project/references.html#sp80038d)) is counter mode plus a *tag*, a checksum that only the holder of the key can compute. Encryption together with such a tag is called *authenticated encryption*.

The tag treats the ciphertext blocks $C_1, \dots, C_m$ as the coefficients of a polynomial and evaluates it at a secret point $H = \text{AES}_K(0)$, with arithmetic in a field of $2^{128}$ elements:

$$
\text{tag} = \left( C_1 H^{m+1} + C_2 H^{m} + \cdots + C_m H^{2} + \text{len} \cdot H \right) \oplus \text{AES}_K(\text{nonce} \,\Vert\, 1) .
$$

(Associated data, below, simply comes before the $C_i$ as further coefficients.) Change one bit anywhere and the polynomial has another value, which nobody without the key can predict.

With counter mode or CBC alone, a changed file would decrypt to a damaged key without any warning. With GCM, a wrong password or a changed byte ends in one error and no output.

The nonce has 12 random bytes, the length for which GCM is designed, and the tag has the full 16. Salt and nonce are new on every write, so no pair of key and nonce repeats.

## The file

<figure><img src="/figures/key-file.svg" width="400" height="190" alt="The key file has the fields magic, id, iterations, salt and nonce, followed by the encrypted key and the tag. The first four fields are 33 header bytes and are associated data." loading="lazy"><figcaption>Layout of an encrypted key file, and the parts that the tag protects.</figcaption></figure>

| Field | Bytes | Content |
|---|---|---|
| Format name | 12 | `SECAGG-KF-v1` |
| Owner | 1 | 1 to 7 for a client, 0 for the server |
| Iterations | 4 | 600000 |
| Salt | 16 | Random |
| Nonce | 12 | Random |
| Ciphertext and tag | rest | The private key in PKCS #8 form, encrypted, and 16 bytes of tag |

The first four fields must be readable *before* decryption, so they cannot be encrypted. They are *associated data*: not secret, but covered by the tag, so nobody can change them unnoticed.

## The trap in the iteration count

The iteration count is needed before the tag can be checked. A changed file could say "4 billion iterations" and block the program for minutes. The program therefore accepts only counts from 600,000 to 6,000,000. The lower limit has another purpose: a file that was really written with a weak count is refused and not silently used. The checks run in this order: format name, owner, iteration count, and only then the slow derivation and the tag.

## Around the file

- The files lie outside the source code, by default in `~/.secagg/`, a directory that only the owner may open. Each key file has mode `0600`.
- A new file is written under a temporary name in the same directory, forced to disk, and moved over the old one in a single step. An interrupted write never damages an existing key.
- Passwords are typed at a hidden prompt or arrive through standard input. No script has a password option, because command lines are visible to other programs.
