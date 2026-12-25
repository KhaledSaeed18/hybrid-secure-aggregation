---
title: "The price of recovery"
description: "Two correct sums, one subtraction, one exposed update."
---

Within one round, [recovery](/docs/extensions/recovery.html) keeps every promise. The leak appears when a server looks at two.

## The subtraction

<figure><img src="/figures/two-rounds.svg" width="400" height="168" alt="Round 1 gives the correct sum of five updates. In round 2 the server sends the same model, declares client 1 missing and gets the correct sum of the other four. The difference is the update of client 1." loading="lazy"><figcaption>Two honest-looking rounds and one subtraction.</figcaption></figure>

1. In the first round the server sends an honest model and receives the sum of all five updates.
2. In the second round it sends **the same model**, ignores the upload of client 1, and declares client 1 missing. It receives the correct sum of the other four.
3. It subtracts:

$$
(u_1 + u_2 + u_3 + u_4 + u_5) - (u_2 + u_3 + u_4 + u_5) = u_1 .
$$

The difference is exact, because a client here trains on the same picture in every round.

Neither defence can object. In each round all clients received the same message, so the fingerprints agree and the masks cancel. The project runs this attack with both defences on. It rebuilds the private picture with a pixel error of 0.

## Why it did not exist before

Without recovery, every sum covers all clients. A server that repeats a model gets the same sum again and learns nothing new. With recovery, *the server decides who counts as missing*. That freedom is the leak.

## Why no check closes it

- **Refuse a model seen before?** A model that differs in one weight gives nearly the same update.
- **Refuse a changed list of survivors?** Accepting changed lists is the whole purpose of recovery.

Two measures would help: fresh training data in every round, or noise that the clients add to their updates. Neither is built here. So et al. describe the same weakness for a server that follows the protocol, and propose that clients take part in fixed groups ([So et al., 2023](/docs/project/references.html#so2023)). Here the server itself decides who is missing.

## The consequence

Recovery is a switch, and it is off by default. Whoever turns it on exchanges some confidentiality for availability, and should know it. The program labels the demonstration of this page with `limit shown`:

```bash
python scripts/run_demo.py --scenario recovery-difference
```

## A cousin of this limit

Changing the [number of clients](/docs/protocol/clients.html#a-limit-across-runs) between two runs opens the same kind of leak, without recovery and without any attack.
