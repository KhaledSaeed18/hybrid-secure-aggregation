---
title: "The problem: a server that cheats"
description: "Secure aggregation hides one update among the others. The server decides what the others are."
---

Secure aggregation hides one update *among the others*. It silently assumes that the others contribute something, and that every client computed its update on the same model.

Who makes sure of that? In plain secure aggregation, nobody.

## The gap

Pasquini, Francati and Ateniese pointed out how much this matters ([Pasquini et al., 2022](/docs/project/references.html#pasquini2022)). The server sends the model, so it can send **different models to different clients** in the same round:

- The *target* receives the real model and computes a real update $u_t$.
- All other clients receive a rigged model, built so that their updates are zero at all but ten of the 25,450 positions.

Everybody follows the protocol. The masks cancel as they should. The server receives

$$
\sum_{i} u_i \;=\; u_t + 0 + 0 + \dots + 0 \;=\; u_t .
$$

It is the correct sum, and it is the update of one client. From there, [one division](/docs/foundations/updates-leak.html) gives the picture.

The authors call this **model inconsistency**. No cipher was broken, no key was stolen, and no client noticed anything. Secure aggregation worked perfectly and protected nothing.

## Why it is possible

- The masks cancel whatever model each client received. They were made from a secret of the pair, and the model plays no role in them.
- No client can see what the others were sent. They can talk only through the server, and the server is the one who cheats.

## The question of this project

> How can the clients of a pairwise-masking protocol make sure that their masks give way only when all of them received the same message, when the server that relays every message is the adversary?

The same paper proposes two answers, and the project builds both:

- **[Defence A](/docs/attack/defence-a.html):** bind the masks to the received message. Different messages give different masks, and the sum stays noise.
- **[Defence B](/docs/attack/defence-b.html):** compare signed fingerprints of the received message before anybody uploads.

The authors describe both as heuristics. While choosing this topic, we searched for an open implementation of the two defences, shown against a working masking protocol, and found none. The common federated learning frameworks implement the base protocol only, and a later protocol describes the first defence in a paragraph without implementing it ([Ma et al., 2023](/docs/project/references.html#ma2023)). We do not claim that no such code exists, only that we did not find it.

## What was built

- A pairwise-masking protocol for one server and three to seven clients, written from standard mechanisms and run as separate processes over TCP.
- The attack against this very protocol, including the reconstruction of the target's picture.
- Both defences, each of which can be switched on alone, so that each is tested alone.
- Extensions: a server signature that turns cheating into [evidence](/docs/extensions/evidence.html), [recovery](/docs/extensions/recovery.html) from lost clients, [training](/docs/extensions/training.html) over many rounds, [three to seven clients](/docs/protocol/clients.html), a [simulation](/simulation.html) of every round, and an attack that [the defences cannot stop](/docs/attack/same-model.html).

You now know the problem. The next part explains the [tools](/docs/crypto/overview.html).
