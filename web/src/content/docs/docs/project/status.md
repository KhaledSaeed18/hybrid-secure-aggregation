---
title: "What was built"
description: "The goals of the project, what came of each, and where to find it."
---

## The goals

| Goal | Result | Shown in |
|---|---|---|
| Protocol | One process for the server and one for each client, over TCP. In an honest round the server's result equals the true sum exactly, on all 25,450 numbers | [One round](/docs/protocol/round.html), [results](/docs/testing/scenarios.html) |
| Attack | The server's result equals the target's update at the attacked positions, and the target's picture is rebuilt without an error | [Suppression](/docs/attack/suppression.html) |
| Defences | Defence A alone: the result is noise. Defence B alone: no client uploads. Both together: no client uploads | [A](/docs/attack/defence-a.html), [B](/docs/attack/defence-b.html) |
| Tests | 3,769 automated tests, with each defence alone in every scenario, and invalid inputs of every kind | [The suite](/docs/testing/suite.html) |
| Limits | Assumptions, residual risks and limitations stated | [Limits](/docs/security/limits.html) |

## The extensions

| Extension | State | Shown in |
|---|---|---|
| Signed round messages and evidence | Done | [Evidence](/docs/extensions/evidence.html) |
| Encrypted channel between clients | Done | [The channel](/docs/crypto/share-channel.html) |
| Clients that drop out | Done, up to three lost clients | [Recovery](/docs/extensions/recovery.html) |
| More rounds, clients and training steps | Done: 1 to 10 steps, 3 to 7 clients | [Training](/docs/extensions/training.html), [clients](/docs/protocol/clients.html) |
| Attack with the same model for everyone | Done: a limit shown | [Same model](/docs/attack/same-model.html) |
| Graphical view of the rounds | Done | [The web site](/docs/implementation/web-site.html) |
| Second attack of the paper | Not built | [Why](/docs/project/future.html) |

## The repository

Everything is in one [repository](https://github.com/KhaledSaeed18/hybrid-secure-aggregation).

| Path | Content |
|---|---|
| `README.md` | Installation, every scenario, training, evidence, recovery, starting the parties by hand |
| `docs/design-spec.md` | The [protocol design](/docs/reference/design-spec.html), with the reason for every choice |
| `docs/security.md` | The [security properties](/docs/reference/security.html), their assumptions and the remaining risks |
| `docs/interfaces.md` | The [modules](/docs/reference/interfaces.html) and all options of the scripts |
| `src/secagg/` | The protocol code |
| `scripts/` | The programs a user runs |
| `tests/` | The automated tests |
| `web/` | This web site: the pages, the simulation and the documentation |
