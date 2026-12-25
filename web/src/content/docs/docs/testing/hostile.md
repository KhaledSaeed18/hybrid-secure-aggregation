---
title: "Hostile input"
description: "What happens when the server lies, repeats itself, or sends garbage."
---

The server controls every byte that a client reads. So the parsers are part of the defence, and most tests are about things that should *not* work.

To *abort* means that the client erases its round secrets, uploads nothing and returns to the idle state.

| Class | Cases tested | Observed behaviour |
|---|---|---|
| Key file | Wrong password; one changed bit in each field; missing or extra byte; file of another client | Load fails with an error, no key is returned |
| Iteration count | Below 600,000; far above 6,000,000 | Refused before any key derivation |
| Key agreement | Forged signature; key outside the roster; signed values 0, 1, $p-1$ and $p$; old, copied or swapped entries | Client aborts before the round message |
| Round message | Wrong length or header; learning rate or number of steps out of range; weight not finite or above $10^6$ | Client aborts before training |
| Fingerprints | Different $h$ or $T$ with a valid signature; five copies of the client's own entry; entry of an earlier round; forged signature | Client aborts, no upload |
| Message order | Second round message; any illegal type in any state; round start during a round | Client aborts |
| Round number | Equal to or below the last one | Refused; no new key is created |
| Damaged content | Empty, random, shortened or changed bodies in every state | No crash; with defence B, no upload |
| Random bytes | Sent to a client over the socket, in and between rounds | Connection ends, no crash |
| Peers | Client silent or gone during a round; server silent; connections without an introduction | Round aborts on time; silent connections are closed |
| Evidence | Single changed bits in a record; random entries | Record rejected; no false record |
| Recovery | Share with a changed bit, or moved to another pair, round or run; only two signatures; forged or moved signature; different survivor lists; second request | Client aborts and releases nothing more |

## Three cases that aim at the logic

These do not attack a cipher. They attack the reasoning of [defence B](/docs/attack/defence-b.html).

**Five copies of one fingerprint.** The server answers client 1 with five copies of client 1's own entry. All signatures in it are genuine, and all values match. The client aborts, because position 2 must hold a statement of client 2. The case was also tested with the identifiers rewritten to 1 to 5. Then the signature check fails, because the identifier is part of the signed bytes.

**A second round message.** The server lets the clients compare fingerprints of one model and then sends another. The client is waiting for the fingerprint list, so it aborts without looking at the new model.

**An old fingerprint.** The server replays a validly signed entry from an earlier round, once unchanged and once with the round field updated. The first is refused because of its round number, the second because the signature covers the old number.

## Random and mutated input

Inputs chosen by a person cover what that person thought of. Three more groups of tests come from other sides. All use fixed seeds, so a failure can be repeated.

**Fuzzing: never crash.** 127 tests send random and mutated bytes to every function that parses a message. Each may answer with a valid result or with its documented error, and with nothing else. Other tests damage one message in the middle of a real round, in every state and with every setting.

**Hostile byte streams: never hang.** Twelve tests work on the raw bytes of a connection. The peer announces a false length, stops in the middle of a frame, sends one byte at a time, or never reads. Every wait ends within its time limit.

**Properties: correct for all inputs.** 247 tests check mathematical statements on random inputs. The central one: for random updates and random keys, the masked updates add up to exactly the sum of the plain updates, for every number of clients. Its counterpart: the sum is wrong as soon as one client binds its masks to another fingerprint.

None of the three groups found a defect. Their value is a different one: they support the claims with many more inputs, and they will notice if a later change breaks them. A test that never fails could also be a test that checks nothing. So the length checks were removed from two parsers on purpose, and the fuzz tests reported both.
