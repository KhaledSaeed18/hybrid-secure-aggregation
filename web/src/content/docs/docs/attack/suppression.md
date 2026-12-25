---
title: "The attack: gradient suppression"
description: "How a server silences every client except one, and reads its picture out of a correct sum."
---

This is the attack of Pasquini, Francati and Ateniese ([Pasquini et al., 2022](/docs/project/references.html#pasquini2022)). The server breaks no cryptography. It uses the one power that everybody gives it: to send the model.

## The plan

<figure><img src="/figures/attack.svg" width="400" height="329" alt="The malicious server sends the honest model to client 1 and a rigged model to clients 2 to 5. Client 1 uploads a real update, the others zeros at the attacked positions. All masks cancel, and the sum is the update of client 1." loading="lazy"><figcaption>Gradient suppression with client 1 as the target.</figcaption></figure>

- **The target** receives the honest model.
- **All others** receive the same model with $W_1 = 0$ and $b_1 = -1$.

## Why the others contribute nothing

Take any picture $x$. Every hidden unit of the rigged model computes

$$
z_1 = 0 \cdot x - 1 = -1 .
$$

This is negative for *every* picture, so every ReLU is off and $a_1 = 0$. Now go through the [four gradients](/docs/foundations/neural-network.html#backward-the-gradient):

| Gradient | Formula | With the rigged model |
|---|---|---|
| $\nabla_{W_1}$ | $\delta_1 x^{\top}$ | zero, because no error passes a unit that is off |
| $\nabla_{b_1}$ | $\delta_1$ | zero, for the same reason |
| $\nabla_{W_2}$ | $\delta_2 a_1^{\top}$ | zero, because $a_1 = 0$ |
| $\nabla_{b_2}$ | $\delta_2$ | **not** zero |

<figure><img src="/figures/rigged-unit.svg" width="400" height="214" alt="For the target a hidden unit is on and its row of the update is the picture times a number. For the others every unit is off and the update is exactly zero." loading="lazy"><figcaption>One hidden unit, seen by the target and by the others.</figcaption></figure>

Only the ten values of $b_2$ survive, because the output bias does not depend on the hidden layer. The other 25,440 positions, the *attacked positions*, are exactly zero. Not small: zero.

## What the server receives

All clients follow the protocol, so all masks cancel. At the attacked positions

$$
\sum_{i} u_i = 0 + 0 + 0 + 0 + u_{\text{target}} .
$$

The argument for secure aggregation has not failed. The server really does learn only the sum. But it chose the models so that four of the five terms are zero. Masking guarantees nothing about **what** is summed.

## From the update to the picture

The rest is the [one division](/docs/foundations/updates-leak.html) that you already know. The server decodes the sum, takes the hidden unit with the largest $b_1$ value, and divides.

<figure><img src="/figures/reconstruction.svg" width="400" height="214" alt="The private picture of client 1 and the picture rebuilt by the server from the sum. All 784 pixels are equal." loading="lazy"><figcaption>The result of a real run with real masks. The largest pixel error is exactly 0.</figcaption></figure>

Why *exactly* 0, although the update was rounded? The pixels of the built-in digits are 0 or 1. Where a pixel is 1, the value in $W_1$ and the value in $b_1$ are the same number and are rounded in the same way, so their quotient is exactly 1. With grey pixels a small rounding error would remain.

## With several local steps

More training steps are no protection:

- **The others stay silent in every step.** Their gradients for $W_1$ and $b_1$ are exactly zero, so these weights do not move. Only $b_2$ moves, and it has no influence on the hidden layer. In the next step every unit is off again.
- **The picture can still be rebuilt.** Each step adds a multiple of the same $x$, and the quotient is $x$ again. The server does not even need to know the number of steps.

This was measured with one, two, five and ten steps, for every target and five starting models. It worked every time.

## What nobody notices

The target sees an ordinary model. The others see a strange one, but nothing in plain secure aggregation tells them to look, and nothing tells them that the target got another. The round completes. Every signature was valid.
