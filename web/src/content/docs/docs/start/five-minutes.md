---
title: "The project in five minutes"
description: "The whole story on one page: the idea, the attack, the two defences and the limits."
---

This page tells the whole story once, quickly. Every step links to the page that explains it properly.

## The idea

Several parties want to train one model together, but none of them wants to show its data. In [federated learning](/docs/foundations/federated-learning.html) the data stays where it is. Each party, called a *client*, computes how the shared model should change and sends only that change, its *update*, to a server.

An update is not harmless. For a simple network, [one division](/docs/foundations/updates-leak.html) turns it back into the picture it was computed from.

But the server does not need any single update. It needs their sum. [Secure aggregation](/docs/foundations/secure-aggregation.html) gives it exactly that:

- Every two clients agree on a secret random list of numbers, a *mask*.
- One of the two adds the mask to its update, the other subtracts it.
- Each upload looks like noise. In the sum of all uploads, every mask meets its opposite and disappears.

<figure><img src="/figures/pair-masks.svg" width="400" height="214" alt="Three clients share three masks. Each client adds or subtracts its two masks and sends a number that looks random. The server adds the three numbers and gets 35, the true sum." loading="lazy"><figcaption>The idea with three clients and small numbers. The server sees 20, 60 and 55, and learns only the sum.</figcaption></figure>

## The cryptography

The clients can talk only through the server, which reads everything. So each pair needs a way to agree on a secret in front of a listener, and to be sure that the other side is a real client. That is the job of *asymmetric* cryptography: [Diffie-Hellman](/docs/crypto/diffie-hellman.html) key agreement, signed with [RSA](/docs/crypto/rsa-pss.html). The mask itself has 25,450 numbers and must be made quickly. That is the job of *symmetric* cryptography: [AES in counter mode](/docs/crypto/aes-ctr.html). A system that joins the two is called [hybrid](/docs/crypto/overview.html).

## The attack

Every step above can work perfectly and still protect nothing. A malicious server sends the real model to one client, the target, and a rigged model to all the others. The rigged model is built so that their updates are zero at all but ten of the 25,450 positions. All masks cancel, the sum is correct, and it is the update of the target alone. This is [model inconsistency](/docs/foundations/model-inconsistency.html), published by Pasquini, Francati and Ateniese ([Pasquini et al., 2022](/docs/project/references.html#pasquini2022)).

## The two defences

- **[Defence A](/docs/attack/defence-a.html)** puts a fingerprint of the received model into the recipe of every mask. Clients that received different models make different masks, so the masks do not cancel and the server reads noise.
- **[Defence B](/docs/attack/defence-b.html)** lets the clients sign and compare their fingerprints *before* anybody uploads. If two differ, nobody sends anything.

## What was measured

| Situation | What the server gets |
|---|---|
| Honest round | The exact sum of all updates |
| Attack, no defence | The target's update, and its picture with no wrong pixel |
| Attack, defence A | Noise |
| Attack, defence B | Nothing: no client uploads |

The results come from real rounds with real processes, for three to seven clients, and 3,777 automated tests hold them in place. [All results](/docs/testing/scenarios.html).

## The limits

- A server that sends **every** client the same rigged model leaves nothing to compare. Both defences pass, and the server still reads single pictures out of the correct sum. The project [builds this attack too](/docs/attack/same-model.html) and shows it.
- The guarantee holds for **one round**. Two correct sums that differ by one client [give that client away](/docs/extensions/recovery-limit.html).
- The clients are assumed to be honest. [All limits](/docs/security/limits.html).
