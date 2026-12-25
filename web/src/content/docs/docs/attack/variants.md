---
title: "Two more forms of the attack"
description: "Changing the learning rate or the number of steps is enough. This is why the fingerprint covers everything."
---

A first idea for a defence would be to compare the *weights* that the clients received. The two attacks on this page would walk straight past it.

## Form 2: the learning rate

Everybody receives the same honest weights. The target gets the usual learning rate, all others get $\eta = 0$. Their update is

$$
u = -0 \cdot \nabla L = 0
$$

at **every** position, the output bias included. The sum then equals the target's update at all 25,450 positions. This form is simpler than the first one and gives more.

A learning rate of 0 is accepted by the clients on purpose. Refusing it would not help, because a rate of $10^{-30}$ would have the same effect after rounding.

## Form 3: the number of steps

Everybody receives the same weights *and* the same learning rate. Only the number of local steps differs: one for the others, two or more for the target.

The model is $W_1 = 0$, $b_1 = 1$, $W_2 = 0$, $b_2 = 0$. The hidden layer is on, but the output does not depend on it yet.

1. **First step.** The error that travels back to the hidden layer is $W_2^{\top} \delta_2 = 0$, because $W_2 = 0$. So $W_1$ and $b_1$ do not move for anybody. $W_2$ and $b_2$ do.
2. **Second step.** Now $W_2$ is no longer zero. The error reaches the hidden layer, and $W_1$ and $b_1$ change. Only the target gets this far.

At the positions of $W_1$ and $b_1$ the sum is the target's update, exactly, and with the usual learning rate of 0.1 the picture can be rebuilt. This form was found in a review of this design.

## The lesson

Two clients can hold identical weights and an identical learning rate and still not have trained on the same terms. Hence the principle of [the round message](/docs/protocol/round-message.html): everything that influences what a client computes is covered by one hash.

| Form | What differs | Positions exposed | Scenario |
|---|---|---|---|
| Suppression | The weights | 25,440 | `attack` |
| Learning rate | One number in the header | 25,450 | `lr-attack` |
| Number of steps | One number in the header | 25,120, those of $W_1$ and $b_1$ | in the tests |

The defences treat all three alike, because all three change $h$.
