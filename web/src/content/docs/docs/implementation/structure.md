---
title: "Structure of the code"
description: "The modules of the package, their size and what each one is responsible for."
---

The package `secagg` has 35 modules with 6,213 lines. The nine scripts have 866 lines, and the tests 16,787. Comments and blank lines are counted.

| Modules | Lines | Responsibility |
|---|---|---|
| `client` | 489 | The client state machine |
| `server` | 446 | The honest server state machine |
| `recovery` | 493 | Dropout recovery: advert with two keys, encrypted shares, self mask, survivor list, removal of masks |
| `shamir` | 72 | Secret sharing, $t$ of $n$, modulo $q$ |
| `attack` | 226 | The malicious servers, reconstruction of pictures, the same rigged model for everyone |
| `kex`, `group15` | 210 | Signed key agreement, key-list hash |
| `masks` | 101 | Key derivation, mask keys, mask vectors, masking |
| `encoding` | 55 | Fixed-point numbers, sum modulo $2^{32}$ |
| `identity` | 190 | RSA signatures, roster of public keys and its size |
| `keystore`, `enrol` | 429 | Encrypted key files, key setup, password input |
| `roundmsg`, `fingerprints` | 229 | Round message, signed fingerprints |
| `evidence` | 230 | Server signatures, evidence records |
| `wire`, `net` | 620 | Message frames, TCP connections, time limits |
| `model`, `data` | 217 | Neural network, built-in digit pictures |
| `demo`, `scenarios`, `processes`, `handover`, `cli` | 664 | The demonstration: scenarios, the processes, what they report, errors of the scripts |
| `results` | 206 | Comparison of the numbers, expected results, pictures rebuilt |
| `replay`, `site`, `webserver` | 470 | One round as data, the files of the web site and their recording, local web server |
| `training`, `trace`, `local` | 659 | Training, round view, a round in one process |
| `params`, `errors`, `__init__` | 128 | Constants, error types |
| `cohort` | 79 | The number of clients, its identifiers and the threshold |

## Three decisions behind it

**All constants in one place.** `params` holds nearly every protocol constant. The prime is in `group15`, and the limits of the learning rate are in `roundmsg`. No message can change them, and no received message can switch a defence off.

**The number of clients is a value, not a constant.** A small object, the *cohort*, holds it with the identifiers and the threshold. The protocol functions receive it explicitly, without a default, so nobody can forget it and silently get five. Only the server object, whose number is its own setting, starts with five. A client builds its cohort from its own roster.

**State machines without sockets.** A client offers one method, `handle`, which takes a message and returns the messages to send. The module `local` passes these messages between objects in one process, and `net` passes the same messages over TCP.

## The attacks are small

The structure pays off for the attacker too. `MaliciousServer` is a subclass of the honest server that replaces only the method choosing the round message for a client. `DifferencingServer` shows the [limit of recovery](/docs/extensions/recovery-limit.html): it repeats a model and ignores one upload. `SameModelServer` sends every client [the same rigged model](/docs/attack/same-model.html).

## Recovery is a switch

[Recovery](/docs/extensions/recovery.html) adds three waiting states to the client and six message types to the wire format. While it is off, no message changes. The signature labels of the two modes differ, so a signed value from one mode is never valid in the other.

The functions of every module are described in the [module interfaces](/docs/reference/interfaces.html).
