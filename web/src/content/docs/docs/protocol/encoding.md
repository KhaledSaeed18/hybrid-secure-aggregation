---
title: "From real numbers to exact sums"
description: "Fixed-point encoding, the bound that keeps a sum from wrapping, and a trap with negative numbers."
---

Masks work on integers modulo $2^{32}$. An update consists of real numbers. *Fixed-point encoding* connects the two: multiply by a scale, round, and keep the integer.

## Encoding

$$
q = \operatorname{round}\big( \operatorname{clip}(u, -16, 16) \cdot 2^{24} \big) \bmod 2^{32}
$$

1. **Clip.** Values outside −16 to 16 are cut to the limit.
2. **Scale** by $F = 2^{24} = 16{,}777{,}216$. One step of the integer is then about $6 \cdot 10^{-8}$.
3. **Round** to the nearest integer; exact halves go to the even neighbour.
4. **Reduce** modulo $2^{32}$. A negative number moves to the upper half of the range.

| Value $u$ | Encoded | Decoded again |
|---|---|---|
| 0.5 | 8,388,608 | 0.5 |
| −1.0 | 4,278,190,080 | −1.0 |
| 0.1 | 1,677,722 | 0.10000002384… |
| −0.000000001 | 0 | 0.0 |
| 20.0 | 268,435,456 | 16.0, clipped |

## Decoding

A sum $S$ from 0 to $2^{32} - 1$ is read as a signed number: if $S \ge 2^{31}$, subtract $2^{32}$. Then divide by $2^{24}$.

<figure><img src="/figures/number-line.svg" width="400" height="118" alt="The range from 0 to 2 to the 32. The lower half stands for zero and positive values, the upper half for negative values. The largest sums of seven clients stay clear of the middle." loading="lazy"><figcaption>How a 32-bit word is read. The middle, 2³¹, must never be reached.</figcaption></figure>

## The bound: why at most seven clients

If a true sum crossed $2^{31}$, it would come back with the wrong sign. So it must never get there. One encoded value is at most $16 \cdot 2^{24} = 2^{28}$ in size. For $n$ clients

$$
\left| \sum_i q_i \right| \;\le\; n \cdot 2^{28} .
$$

| $n$ | Largest possible sum | Compared with $2^{31} = 2{,}147{,}483{,}648$ |
|---|---|---|
| 3 | 805,306,368 | below |
| 4 | 1,073,741,824 | below |
| 5 | 1,342,177,280 | below |
| 6 | 1,610,612,736 | below |
| 7 | 1,879,048,192 | below |
| 8 | 2,147,483,648 | **equal**, and would decode as $-2^{31}$ |

Each client clips its own values, so the bound holds whatever the server sends.

Clipping changes the result only if a value is above 16. In a training run with the default settings the largest value was 0.29.

## The sum is exact

Rounding happens once, on each client, before masking. Everything after it is integer arithmetic, in which the masks cancel without any error. So the decoded sum is not *nearly* the sum of the encoded updates. It **is** that sum, and the tests compare integers without a tolerance.

Compared with training without protection, the only difference is the rounding. One value is off by at most half a step, and so is the average:

$$
\frac{1}{2} \cdot 2^{-24} \approx 2.98 \cdot 10^{-8} .
$$

[The measurements](/docs/extensions/training.html) stay below this bound in every round.

## The trap

Converting a *negative* real number directly to an unsigned integer is not defined. On the development machine NumPy returned 0: the values −1 and −5 both became 0. All negative values of an update could vanish this way, and the masks would still cancel. The protocol would seem to work.

The code therefore takes one fixed path through signed 64-bit integers:

```python
rounded = np.rint(np.clip(u, -CLIP, CLIP) * SCALE)  # round half to even
return (rounded.astype(np.int64) % MODULUS).astype(np.uint32)
```

This was found in a review of the design, before any code existed.
