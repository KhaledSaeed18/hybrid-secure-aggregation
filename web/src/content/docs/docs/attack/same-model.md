---
title: "What neither defence can see"
description: "A server that sends everyone the same rigged model leaves nothing to compare, and still reads single pictures."
---

Both defences compare what the clients received. What if every client receives **the same** malicious model? All fingerprints agree, all masks cancel, and the sum is correct. The project builds this attack too, so that the limit is shown and measured and not only stated.

It follows the "imprint" layer of Fowl et al. ([Fowl et al., 2022](/docs/project/references.html#fowl2021)), which reads single samples out of an update that sums over many samples. Here the sum runs over clients, each with one sample. So the same idea reads single *clients* out of the sum that secure aggregation produces.

## The idea: sort the clients into bins

Suppose the server knew that some value in the sum came from one client only. Then the [one division](/docs/foundations/updates-leak.html) would work on it. So it builds a model that sorts the pictures.

Every hidden unit computes **the same number** from a picture:

$$
m = w \cdot x,
$$

a random projection. But every unit has another threshold $c_0 < c_1 < \dots < c_{31}$. Unit $k$ is on exactly when $m > c_k$. A picture with $c_j < m \le c_{j+1}$ therefore switches on the units 0 to $j$ and no others. We say that the client lies in *bin* $j$.

<figure><img src="/figures/bins.svg" width="400" height="150" alt="A line with 32 thresholds and the measures of the seven pictures. Clients 3 and 5 lie between the same two thresholds; the other clients are alone." loading="lazy"><figcaption>Where the seven built-in pictures land, with the published seed.</figcaption></figure>

## Reading a bin

The second layer is built so that every active unit of one client receives the same error value $g_i$. Then the row $k$ of $\nabla_{W_1}$ in the sum is

$$
\sum_{i\,:\,\text{unit } k \text{ is on}} g_i\, x_i .
$$

Rows $j$ and $j+1$ contain the same clients, except those in bin $j$. So take the difference:

$$
\begin{aligned}
\nabla_{W_1}[j,:] - \nabla_{W_1}[j+1,:] &= \sum_{i \in \text{bin } j} g_i\, x_i \\
\nabla_{b_1}[j] - \nabla_{b_1}[j+1] &= \sum_{i \in \text{bin } j} g_i
\end{aligned}
$$

If exactly **one** client is in the bin, the quotient of the two lines is its picture. The top unit alone is the bin above $c_{31}$.

## The rigged model

| Part | Value | Purpose |
|---|---|---|
| $W_1$ | Every row is the same random vector $w = r / \sqrt{0.25 \cdot 784}$ | All units measure the same $m$, roughly standard normal for a picture with a quarter of its pixels inked |
| $b_1$ | $b_1[k] = -c_k$, with $c_k$ the $\frac{k+1}{33}$ quantile of the normal distribution | 33 bins of equal probability |
| $W_2$ | Every column is $(-1, -\tfrac{7}{9}, \dots, \tfrac{7}{9}, 1)$ | All active units of a client get the same $g$ |
| $b_2$ | 0 | |

It is the server's assumption about pictures in general, not knowledge about any one of them. The seed is published so that a run can be repeated.

**Why a random projection and not the brightness?** The simplest measure would be the number of inked pixels. But the built-in digits 2, 3 and 4 all have exactly 224. They would always share a bin. A random direction separates any two different pictures.

## What the server learns

- **The picture** of every client that is alone in a bin above $c_0$. With the published seed these are clients 1, 2 and 4 of five. Clients 3 and 5 share a bin and give a mixture of both pictures.
- **The label,** from the picture and $g$, and with both **the whole update** of that client, bit for bit.
- **Not which client it was.** The sum carries no names.

A bin that no client reached gives a difference of exactly zero, because every client adds the same rounded value to all its active units. The server needs no tolerance.

## How often it works

The seed is a free choice of the attacker. Over 200 seeds, with one local step:

| Clients | Seeds with every client alone | Pictures rebuilt on average |
|---|---|---|
| 3 | 157 of 200 | 2.63 of 3 |
| 4 | 132 | 3.35 of 4 |
| 5 | 99 | 3.93 of 5 |
| 6 | 74 | 4.51 of 6 |
| 7 | 56 | 5.00 of 7 |

More clients collide more often. Even with seven the server rebuilt five pictures on average, each with a pixel error of 0. With ten local steps, measured over 50 seeds, the averages were nearly the same; the design makes no claim for more than one step.

## Why nothing catches it

| Mechanism | Why it stays silent |
|---|---|
| Masks | They hide single updates, and the server uses only the sum |
| Defence A | All fingerprints are equal, so all masks cancel |
| Defence B | All signed fingerprints agree |
| Evidence | The server signed one message only |

## What would help, and is not built

- **Inspecting the model** before training, for example refusing identical rows. How well such a check would hold was not examined.
- **Noise** added by the clients, as in differential privacy.
- **Many samples per client,** which blur what one bin reveals.

None of these was built or tested here, so nothing is claimed about them. The program marks the scenario with the words `limit shown`. [Watch it](/simulation.html) in the simulation, or run it:

```bash
python scripts/run_demo.py --scenario same-model --target 2
```
