---
title: "Documentation"
description: "Learn how a server can add private numbers it cannot read, how it can cheat, and how the clients stop it."
---

**secagg** is a working model of one idea: a server learns the *sum* of the private updates of several clients, and not the single updates. It then plays the dishonest server, breaks its own protocol with a published attack, and defends it in two different ways.

These pages explain everything about it, from the beginning. You need no knowledge of machine learning or cryptography to start: each part builds on the one before, and every term is explained where it first appears.

## Read it in order

1. **[Foundations](/docs/foundations/federated-learning.html).** What federated learning is, how a small network learns, why an update gives away the data behind it, how secure aggregation hides it, and what goes wrong when the server cheats.
2. **[Cryptography](/docs/crypto/overview.html).** Every mechanism on its own page: what it is, the mathematics behind it with small numbers you can check by hand, why it was chosen, and the exact parameters.
3. **[The protocol](/docs/protocol/threat-model.html).** Who is trusted with what, and one round message by message, down to the bytes.
4. **[Attack and defences](/docs/attack/suppression.html).** How the server isolates one client, how each defence stops it, and the attack that neither defence can see.
5. **[Extensions](/docs/extensions/evidence.html).** Proof against a cheating server, rounds that survive a lost client, and training over many rounds.
6. **[Implementation](/docs/implementation/technologies.html).** The code, its structure, and the few lines on which the security depends.
7. **[Tests and results](/docs/testing/method.html).** How it was tested, every measured result, and the defects that were found.
8. **[Security](/docs/security/objectives.html).** The arguments, the assumptions, and everything that is *not* protected.

## Or start from what you need

| You want to | Go to |
|---|---|
| see it before reading anything | the [simulation](/simulation.html), which plays real rounds step by step |
| understand it in five minutes | [The project in five minutes](/docs/start/five-minutes.html) |
| run it on your computer | [Install and run](/docs/guides/install.html) |
| follow a round by hand, with small numbers | [A whole round by hand](/docs/protocol/by-hand.html) |
| look up a word or a symbol | [Glossary and symbols](/docs/project/glossary.html) |
| look up a byte format or a rule | [Protocol design](/docs/reference/design-spec.html) |
| judge what it protects | [Limits and open risks](/docs/security/limits.html) |

:::note
This is a project for learning, not a product. The two defences stop three forms of one attack. They are heuristics from a published paper, and these pages claim no more.
:::
