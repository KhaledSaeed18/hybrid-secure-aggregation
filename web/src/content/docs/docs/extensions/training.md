---
title: "Training over many rounds"
description: "Does the protection damage the learning? Twenty rounds, compared weight by weight."
---

A protection that ruins the model would be of little use. So the project trains the network for 20 rounds with both defences on, and again with plain federated averaging, without masks or encoding, and compares the two.

## The result

<figure><img src="/figures/training-loss.svg" width="400" height="232" alt="Two curves of the mean loss over 20 rounds lie exactly on each other and fall from 2.24 to 0.02." loading="lazy"><figcaption>Mean loss with the protocol and with plain averaging. The curves lie on each other.</figcaption></figure>

| After round | Mean loss |
|---|---|
| 0 | 2.2411 |
| 1 | 0.8285 |
| 10 | 0.0451 |
| 20 | 0.0214 |

From round 5 on, all five pictures were classified correctly.

The only source of difference is the [rounding of the encoding](/docs/protocol/encoding.html#the-sum-is-exact). In one round it may change a weight by at most $2.98 \cdot 10^{-8}$. The largest value measured in this run was $2.3 \cdot 10^{-8}$. After 20 rounds, the largest difference between any two weights of the two models was $1.3 \cdot 10^{-7}$.

This shows that the protocol preserves the training result. It says nothing about the quality of the model on new pictures. There are only five.

## More steps in each round

| Local steps | Loss after 20 rounds |
|---|---|
| 1 | 0.0214 |
| 2 | 0.0154 |
| 5 | 0.0099 |
| 10 | 0.0068 |

The rounding error of a single round stays below the same bound. Over many rounds the two models drift apart a little faster, to $5.7 \cdot 10^{-6}$ with ten steps, because each round starts from slightly different weights.

## Three to seven clients

Training agreed with plain averaging for every number of clients. The final loss was the same to six decimal places, between 0.0070 for three clients and 0.0305 for seven. The largest rounding error of a round was between $2.3 \cdot 10^{-8}$ and $2.8 \cdot 10^{-8}$.

## How the comparison works

Comparing only the two final models would be a weak test, since two runs drift apart by nature. The script checks **every round alone**: from the protected model before the round, one plain round must give the protected model after it, up to the rounding bound. If one round fails, the script ends with an error.

## Run it

```bash
python scripts/run_training.py --rounds 20
```

The output of a short run with real processes:

```
round  protected loss  plain loss  correct
------------------------------------------
start        2.241139    2.241139      2/5
    1        0.828501    0.828501      3/5
    2        0.629247    0.629247      3/5
    3        0.377453    0.377453      4/5
    4        0.250474    0.250474      4/5
    5        0.147496    0.147496      5/5

Completed rounds:                              5 of 5
Largest difference between the final weights:  6.4e-08
Largest error of a single round:               2.3e-08 (rounding allows 3.0e-08)
Largest value of an update:                    0.2882 (clipped above 16)
```

`--local-steps 5` trains five steps in each round, and `--plot FILE` draws the two curves.
