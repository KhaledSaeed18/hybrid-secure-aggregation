---
title: Documentation
description: Where to start with secagg, and where every detail is written down.
---

secagg lets a server learn the sum of the private updates of three to seven clients and nothing about any single one. It then plays the dishonest server, breaks its own protocol with a published attack, and defends it.

## Where to start

- **See it.** The [simulation](/simulation.html) follows every message of a round, honest or attacked.
- **Understand it.** The [protocol design](/docs/reference/design-spec.html) gives every message, byte format and parameter, with the reasons.
- **Judge it.** The [security properties](/docs/reference/security.html) say what is protected, what is not, and which tests hold each property.
- **Read the code.** The [module interfaces](/docs/reference/interfaces.html) describe the functions of every module.

## Run it on your computer

The set-up, the scripts and their options are in the [README](https://github.com/KhaledSaeed18/hybrid-secure-aggregation#readme).

:::note
This is a project for learning, not a product. The defences stop three forms of one attack, and the design claims no more.
:::
