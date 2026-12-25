---
title: "Why an update gives away the data"
description: "One division turns an update back into the picture it was computed from."
---

It is tempting to think that an update is only "statistics". It is much more than that. Published attacks rebuild training pictures from updates by a long search ([Zhu et al., 2019](/docs/project/references.html#zhu2019)). For a network whose first layer is fully connected, no search is needed at all ([Phong et al., 2018](/docs/project/references.html#phong2018)).

## One division

The [previous page](/docs/foundations/neural-network.html) ended with two formulas for the hidden layer. For one unit $k$ they say

$$
\nabla_{W_1} L\,[k,:] = \delta_{1,k} \cdot x, \qquad \nabla_{b_1} L\,[k] = \delta_{1,k} .
$$

The first is the picture times an unknown number. The second *is* that number. So for any unit that was on, whoever holds the gradient computes

$$
x = \frac{\nabla_{W_1} L\,[k,:]}{\nabla_{b_1} L\,[k]} .
$$

That is all. No training data, no guessing, no computing power. The update is $u = -\eta \nabla L$, and the factor $-\eta$ stands above and below the line, so it cancels too.

### A tiny example

Take a "picture" of three pixels, $x = (0,\ 1,\ 0.5)$, and suppose that the error reaching unit $k$ is $\delta_{1,k} = 0.2$. The client's gradient contains

$$
\nabla_{W_1} L\,[k,:] = (0,\ 0.2,\ 0.1), \qquad \nabla_{b_1} L\,[k] = 0.2 .
$$

Dividing gives $(0,\ 1,\ 0.5)$: the picture.

## In the real network

<figure><img src="/figures/reconstruction.svg" width="400" height="214" alt="Two pictures of the digit 1 side by side. The left one is the private picture of client 1, the right one was computed by the server. They are identical in all 784 pixels." loading="lazy"><figcaption>The private picture of client 1, and the picture that the server computed from the update. The largest pixel error is exactly 0.</figcaption></figure>

The code of the project does it in five lines. It uses the unit with the largest divisor, because that keeps the effect of rounding smallest:

```python
gW1, gb1, _, _ = unflatten(-update / learning_rate)
k = np.argmax(np.abs(gb1))
if gb1[k] == 0:
    raise ValueError("no hidden unit was active, so the input cannot be rebuilt")
return gW1[k, :] / gb1[k]
```

One active unit is enough. With the starting weights of the project, 14 to 18 of the 32 units are on for each of the five pictures.

## What about larger batches and more steps?

- **Several local steps** do not help. Each step $s$ adds $-\eta\, \delta_1^{(s)} x$ to the row and $-\eta\, \delta_1^{(s)}$ to the bias, always with the same $x$. The quotient of the two sums is $x$ again.
- **Several pictures** in one update give a weighted mixture of pictures instead of a clean one. That makes this simple calculation harder. It is not a protection: there are attacks made for that case, and one of them appears [later in these pages](/docs/attack/same-model.html).

## The conclusion

An update must be treated like the data itself. It must not be shown to the server, and yet the server needs something to improve the model with. The way out is that it needs only the [sum](/docs/foundations/secure-aggregation.html).
