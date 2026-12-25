---
title: "A whole round by hand"
description: "One honest round and one attacked round with numbers small enough for paper."
---

The real protocol uses numbers with 900 digits. This page plays the same round with tiny ones. The structure is real; the hash, the key derivation and the cipher are replaced by toy formulas, which would protect nothing.

## The toy rules

- Three clients. Their updates are single numbers: 5, 10 and 20.
- Diffie-Hellman with $p = 23$ and $g = 2$.
- Masking modulo 100.
- The *model* is one number, and its fingerprint $h$ is that number itself.
- In place of HKDF and AES: $\text{mask}(s, h) = s \cdot (h + 5) \bmod 100$. Like the real chain, it depends on the secret of the pair *and* on the fingerprint.

## Key agreement

| Client | Private | Public $2^x \bmod 23$ |
|---|---|---|
| 1 | 6 | 18 |
| 2 | 9 | 6 |
| 3 | 4 | 16 |

The public values pass through the server, signed. Each pair computes its secret:

| Pair | One side | Other side | Secret $s$ |
|---|---|---|---|
| 1, 2 | $6^6 \bmod 23$ | $18^9 \bmod 23$ | 12 |
| 1, 3 | $16^6 \bmod 23$ | $18^4 \bmod 23$ | 4 |
| 2, 3 | $16^9 \bmod 23$ | $6^4 \bmod 23$ | 8 |

## An honest round

The server sends everybody the model 3. So $h = 3$ for everyone, and a mask is $8 s \bmod 100$:

$$
m_{12} = 96, \qquad m_{13} = 32, \qquad m_{23} = 64 .
$$

| Client | Calculation | Sends |
|---|---|---|
| 1 | $5 + 96 + 32 = 133$ | 33 |
| 2 | $10 - 96 + 64 = -22$ | 78 |
| 3 | $20 - 32 - 64 = -76$ | 24 |

The server computes $33 + 78 + 24 = 135 \equiv 35$. The true sum is $5 + 10 + 20 = 35$.

## The attack, without a defence

The server sends the honest model 3 to client 1 and a rigged model 9 to clients 2 and 3. The rigged model makes their updates **zero**. Without defence A the masks ignore the model, so they are the same as before.

| Client | Calculation | Sends |
|---|---|---|
| 1 | $5 + 96 + 32 = 133$ | 33 |
| 2 | $0 - 96 + 64 = -32$ | 68 |
| 3 | $0 - 32 - 64 = -96$ | 4 |

The sum is $105 \equiv 5$: **the update of client 1**. Every client did exactly what the protocol says.

## The attack against defence A

Now the fingerprint is part of every mask. Client 1 has $h = 3$ and uses the factor 8. Clients 2 and 3 have $h = 9$ and use the factor 14.

| Pair | Mask of the first client | Mask of the second | Cancel? |
|---|---|---|---|
| 1, 2 | 96 | 68 | no |
| 1, 3 | 32 | 56 | no |
| 2, 3 | 12 | 12 | yes |

| Client | Calculation | Sends |
|---|---|---|
| 1 | $5 + 96 + 32 = 133$ | 33 |
| 2 | $0 - 68 + 12 = -56$ | 44 |
| 3 | $0 - 56 - 12 = -68$ | 32 |

The sum is $109 \equiv 9$. It is $5 + (96 - 68) + (32 - 56)$, the update plus two leftovers that the server cannot compute. In the real protocol each leftover is a uniform number for each of 25,450 positions, and the result is noise.

## The attack against defence B

Before uploading, the clients exchange signed fingerprints: 3, 9 and 9. Client 1 sees a 9, clients 2 and 3 see a 3. All stop. The server receives nothing.
