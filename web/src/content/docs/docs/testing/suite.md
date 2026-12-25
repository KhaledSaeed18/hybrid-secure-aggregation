---
title: "The test suite"
description: "3,777 tests by area, and how they grew with the project."
---

The suite has 3,777 automated tests, written with pytest ([pytest](/docs/project/references.html#pytest)). All of them pass. The last full run took 304 seconds on a laptop. Many tests run the same check with different inputs, and each input counts as one test.

| Area | Tests | What is checked |
|---|---|---|
| Encoding, model, data, constants | 177 | Negative and extreme numbers, gradient against finite differences |
| Signatures and key files | 188 | File layout, wrong passwords, changed bytes, file modes, roster |
| Key agreement and masks | 132 | Group 15, signed public values, cancelling of masks |
| Round message and frames | 251 | Every field and its limits, frame lengths, time limits |
| Fingerprints and evidence | 233 | Forged, swapped, copied and old entries; validity of records |
| Client state machine | 237 | Every state with every message type, erasure, no early upload |
| Server and attack | 165 | Relaying, summing, late messages, reconstruction |
| Complete rounds in one process | 37 | Every scenario, exact sums |
| TCP, scripts and real processes | 174 | Lost and silent peers, scripts, exit status, no password in output |
| Web site and its server | 269 | Data equals the round, no key in an answer, foreign hosts and paths refused, a wrong round is never published, every link and figure of these pages exists |
| Training and round view | 93 | Agreement with plain averaging, message table |
| Several training steps | 141 | One step as before, no overflow, attacks and defences with up to ten steps |
| Dropout recovery and secret sharing | 466 | Every choice of one or two lost clients, forged and moved shares and signatures, late uploads |
| Fuzzing of parsers and state machines | 127 | Random and mutated bytes never cause a crash |
| Hostile byte streams | 12 | False lengths, cut and slow frames, a peer that does not read |
| Properties over random inputs | 247 | Masks cancel exactly, encoding, secret sharing, for every number of clients |
| Three to seven clients | 757 | Every scenario and attack for every number and target, recovery for every set of lost clients, the bytes of five unchanged, disagreement about the number |
| Same model for everyone | 71 | The rigged model and its bins, every number and target, signed and with recovery, the whole update of a lone client |

## How it grew

<figure><img src="/figures/test-growth.svg" width="400" height="192" alt="Bars for the number of passing tests after each stage, from 486 for the basic modules to 3,777 with the documentation site." loading="lazy"><figcaption>Number of passing tests after each stage of the project.</figcaption></figure>

The largest steps came with the round and its defences, the evidence extension, dropout recovery, and the free number of clients. "First review" and "Hardening" contain tests that exist because somebody examined the code critically. "Robust" adds fuzzing and hostile byte streams, "Prop." the property tests.

"Clean-up" belongs to a revision of the structure of the finished code. It split long functions and one large module without changing the protocol. The complete suite passed afterwards, and the old and the new version, run side by side, gave the same output.

## Run it

```bash
python -m pytest
```
