---
title: "The model and its gradient"
description: "The small network of the project, how it guesses a digit, and the mathematics of one training step."
---

The model of this project recognises digits. It is the smallest network that shows the attack, and it is written by hand in about a hundred lines. This page explains it completely, because both the leak and the attack follow from its formulas.

:::tip[In a hurry?]
Remember two things: a hidden unit that is *off* passes no error back, and the gradient of a hidden unit is *the input picture multiplied by one number*. You can then go on to [why updates leak](/docs/foundations/updates-leak.html).
:::

## The parts

<figure><img src="/figures/network.svg" width="400" height="176" alt="The input of 784 numbers goes through a hidden layer of 32 units to an output of 10 digits. The error travels back and gives the gradient of all 25,450 parameters." loading="lazy"><figcaption>The network: 784 inputs, 32 hidden units and 10 outputs.</figcaption></figure>

- The **input** $x$ is a picture of 28 × 28 pixels, written as 784 numbers from 0 (background) to 1 (ink).
- The **hidden layer** has 32 *units*. Each unit computes one number from the whole picture.
- The **output layer** has 10 values, one for each digit.

Every arrow in the figure carries weights and biases:

| Name | Shape | Numbers | Meaning |
|---|---|---|---|
| $W_1$ | 32 × 784 | 25,088 | One weight for every pixel and hidden unit |
| $b_1$ | 32 | 32 | One bias for every hidden unit |
| $W_2$ | 10 × 32 | 320 | One weight for every hidden unit and digit |
| $b_2$ | 10 | 10 | One bias for every digit |
| Total | | **25,450** | The length $D$ of every update |

## Forward: from the picture to a guess

$$
\begin{aligned}
z_1 &= W_1 x + b_1 && \text{32 raw values} \\
a_1 &= \max(z_1, 0) && \text{ReLU, element by element} \\
z_2 &= W_2 a_1 + b_2 && \text{10 raw scores} \\
p &= \operatorname{softmax}(z_2) && \text{10 probabilities}
\end{aligned}
$$

**ReLU**, the *rectified linear unit*, passes positive values and turns negative ones into zero. A unit with $z_1 > 0$ is *on*; one with $z_1 \le 0$ is *off* and tells the output layer nothing.

**Softmax** turns ten arbitrary scores into probabilities that add up to 1:

$$
p_c = \frac{e^{z_{2,c}}}{\sum_{d=0}^{9} e^{z_{2,d}}} .
$$

The code subtracts the largest score from all ten first. This does not change $p$, because numerator and denominator shrink by the same factor, but it keeps the exponential from overflowing.

## The loss

The client knows the correct digit, the *label* $y$. The *cross-entropy* loss looks only at the probability that the model gave to it:

$$
L = -\log p_y .
$$

If the model is certain and right, $p_y = 1$ and $L = 0$. If it gives the right digit little chance, the loss is large. With the starting weights of the project, client 3 begins with $p_y = 0.0168$ and a loss of 4.09; client 5 is lucky and begins with $p_y = 0.4907$ and a loss of 0.71. The mean over the five clients is 2.2411, the first point of the [training curve](/docs/extensions/training.html).

## Backward: the gradient

The gradient follows from the chain rule, from the output back to the input. Write $\mathbf{1}_y$ for the list that is 1 at position $y$ and 0 elsewhere.

**Step 1: the error at the output.** Softmax and cross-entropy fit together so well that their derivative is simply prediction minus truth:

$$
\delta_2 = \frac{\partial L}{\partial z_2} = p - \mathbf{1}_y .
$$

**Step 2: the output layer.** Since $z_2 = W_2 a_1 + b_2$,

$$
\nabla_{W_2} L = \delta_2\, a_1^{\top}, \qquad \nabla_{b_2} L = \delta_2 .
$$

**Step 3: through the ReLU.** The error travels back through $W_2$. Units that are off had no influence on the output, so they receive no error:

$$
\delta_1 = \begin{cases} \left(W_2^{\top} \delta_2\right)_k & \text{if } z_{1,k} > 0 \\ 0 & \text{otherwise.} \end{cases}
$$

At exactly $z_{1,k} = 0$ the ReLU has no derivative. The project defines it as 0.

**Step 4: the hidden layer.** Since $z_1 = W_1 x + b_1$,

$$
\nabla_{W_1} L = \delta_1\, x^{\top}, \qquad \nabla_{b_1} L = \delta_1 .
$$

Look closely at step 4, because the rest of the project depends on it. Row $k$ of $\nabla_{W_1} L$ is the picture $x$ multiplied by the single number $\delta_{1,k}$. And that same number is also stored, alone, in $\nabla_{b_1} L$.

## In code

The whole gradient is five lines of NumPy in `model.py`:

```python
z1, a1, _, p = forward(W1, b1, W2, b2, x)
d2 = p.copy()
d2[label] -= 1.0  # p - onehot(label)
# The ReLU derivative is 0 where z1 <= 0, including exactly 0.
d1 = np.where(z1 > 0, W2.T @ d2, 0.0)
return np.outer(d1, x), d1, np.outer(d2, a1), d2
```

A formula written by hand can be wrong without any error message. A test therefore compares it with *finite differences*: it changes one weight a little, measures how the loss changes, and checks that the two agree.

## The starting weights

The weights start as random numbers with mean 0 and standard deviation $\sqrt{2/\text{inputs}}$, called *He initialisation*, the usual choice for ReLU layers. The biases start at zero. The random generator has a fixed seed, so a run can be repeated. These numbers are public and protect nothing.

## The data

Each client holds one picture: client $i$ holds the digit $i$. The pictures come from a small bitmap font in the code, 7 rows of 5 cells, where each cell becomes a block of 4 × 4 pixels. Nothing has to be downloaded, and with a different digit for every client it is easy to see whose picture an attack has found.

The model is deliberately small and is not the subject of the project. It is the source of realistic updates, and the target of the attack.
