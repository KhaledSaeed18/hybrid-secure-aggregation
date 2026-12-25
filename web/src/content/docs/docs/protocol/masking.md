---
title: "Making and applying the masks"
description: "From the shared secret of a pair to a masked upload, in four steps."
---

Here the pieces of the [cryptography part](/docs/crypto/overview.html) meet. For client $i$ and every other client $j$, write $lo = \min(i,j)$ and $hi = \max(i,j)$.

**1. The secret.**

$$
s_{ij} = \text{pub}_j^{\,x_i} \bmod p \qquad \text{(384 bytes)}
$$

**2. The key.**

$$
k_{ij} = \text{HKDF}\big( s_{ij},\; \texttt{secagg/mask/v1} \,\Vert\, r \,\Vert\, lo \,\Vert\, hi \,\Vert\, \text{flag} \,\Vert\, [\,h_i\,] \big)
$$

The flag is 1 and the fingerprint $h_i$ is present when defence A is on. Otherwise the flag is 0 and $h_i$ is absent.

**3. The mask.** The first 101,800 bytes of the AES-256-CTR keystream under $k_{ij}$, read as 25,450 integers $m_{ij}$.

**4. The upload.**

$$
y_i = q_i + \sum_{j > i} m_{ij} - \sum_{j < i} m_{ij} \pmod{2^{32}}
$$

## When does a pair cancel?

Both clients of a pair derive the same key only if they hold the same secret **and**, with defence A, the same fingerprint. Then $m_{ij} = m_{ji}$ and the pair disappears from the sum. In every other case two unrelated masks meet, and their difference stays.

## With five clients

| Client | Adds the masks shared with | Subtracts the masks shared with |
|---|---|---|
| 1 | 2, 3, 4, 5 | – |
| 2 | 3, 4, 5 | 1 |
| 3 | 4, 5 | 1, 2 |
| 4 | 5 | 1, 2, 3 |
| 5 | – | 1, 2, 3, 4 |

Each of the ten masks appears once in the middle column and once in the right one.

## What the code insists on

The masking function requires **exactly** $n - 1$ masks, one for every other client. A missing mask would weaken the protection without any visible effect, so it is treated as an error and not as a smaller sum.

```python
if set(masks) != set(cohort.ids) - {own_id}:
    raise ValueError(f"masks are needed for exactly the {cohort.n - 1} other clients")

masked = q.copy()
for j, mask in masks.items():
    if j > own_id:
        masked += mask
    else:
        masked -= mask
```

Addition and subtraction use arrays of unsigned 32-bit integers. These wrap around on overflow, which is exactly arithmetic modulo $2^{32}$.

## If only some clients upload

The server learns nothing. Each uploaded vector still carries the masks shared with the clients that did not upload. In the basic protocol the round then ends without a sum. The [recovery extension](/docs/extensions/recovery.html) is about finishing such a round without giving anything away.
