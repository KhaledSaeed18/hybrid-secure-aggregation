---
title: "Messages on the wire"
description: "Frames, byte rules, message types and sizes."
---

The sizes of all messages are fixed and known in advance. This is a security property as much as a convenience: a message with another length is refused before anyone looks inside, and there is no room for extra bytes.

## Byte rules

- Every integer is unsigned and big-endian, with a fixed width.
- Every floating-point number is IEEE 754 with 64 bits, big-endian.
- A round number has 8 bytes, a client id 1 byte, a Diffie-Hellman value 384 bytes padded with zeros on the left, a signature 384 bytes.
- Labels such as `secagg/kex/v1` are plain ASCII without an end mark.
- Fields simply follow each other. This is unambiguous because every field has a fixed width.

## Frames

TCP delivers a stream of bytes, not messages. So every message travels in a *frame*:

| Length | Type | Body |
|---|---|---|
| 4 bytes | 1 byte | fixed for each type |

The length counts the type and the body. A length above 16 MiB is refused before any memory is reserved for it.

## Message types

| Type | Name | Direction | Body |
|---|---|---|---|
| 0 | `HELLO` | client to server | id |
| 1 | `ROUND_START` | server to client | $r$ |
| 2 | `KEY_ADVERT` | client to server | $r$, id, public value, signature |
| 3 | `KEY_LIST` | server to client | $n$ adverts, in the order of the ids |
| 4 | `ROUND_MSG` | server to client | [the round message](/docs/protocol/round-message.html) |
| 5 | `FINGERPRINT` | client to server | $r$, id, $h$, $T$, signature |
| 6 | `FINGERPRINT_LIST` | server to client | $n$ fingerprints, in the order of the ids |
| 7 | `MASKED_UPDATE` | client to server | $r$, id, 25,450 values of 4 bytes |
| 8 | `RESULT` | server to client | $r$, the raw sum, 25,450 values of 4 bytes |
| 9 | `ABORT` | both | $r$, id (0 for the server) |
| 10 to 15 | [recovery](/docs/extensions/recovery.html) | | `SHARES`, `SHARE_LIST`, `SURVIVORS`, `SURVIVOR_SIG`, `UNMASK_REQUEST`, `UNMASK_SHARES` |

As an example, the 777 bytes of a key advert are 8 (round) + 1 (id) + 384 (public value) + 384 (signature). A fingerprint has 8 + 1 + 32 + 32 + 384 = 457.

## Sizes for each number of clients

| Body | Formula | 3 | 4 | 5 | 6 | 7 |
|---|---|---|---|---|---|---|
| `KEY_LIST` | $777n$ | 2,331 | 3,108 | 3,885 | 4,662 | 5,439 |
| `ROUND_MSG` | $203651 + n$ | 203,654 | 203,655 | 203,656 | 203,657 | 203,658 |
| `FINGERPRINT_LIST` | $457n$ | 1,371 | 1,828 | 2,285 | 2,742 | 3,199 |
| `ROUND_MSG`, signed | $204035 + n$ | 204,038 | 204,039 | 204,040 | 204,041 | 204,042 |
| `FINGERPRINT_LIST`, signed | $841n$ | 2,523 | 3,364 | 4,205 | 5,046 | 5,887 |
| `KEY_LIST`, recovery | $1161n$ | – | 4,644 | 5,805 | 6,966 | 8,127 |
| `SHARES` | $9 + 796(n-1)$ | – | 2,397 | 3,193 | 3,989 | 4,785 |
| `SHARE_LIST` | $8 + 796(n-1)$ | – | 2,396 | 3,192 | 3,988 | 4,784 |
| `SURVIVORS` | $8 + n$ | – | 12 | 13 | 14 | 15 |
| `SURVIVOR_SIG` | $393 + n$ | – | 397 | 398 | 399 | 400 |
| `UNMASK_REQUEST` | $8 + 385n$ | – | 1,548 | 1,933 | 2,318 | 2,703 |
| `UNMASK_SHARES` | $9 + 384n$ | – | 1,545 | 1,929 | 2,313 | 2,697 |

## Time limits

A client waits at most 10 seconds for a message, including its whole transfer. The server has one deadline of 10 seconds for each step and all clients together, and no message restarts it. So a peer that sends single bytes slowly, or many useless messages, cannot hold up a round. With recovery on, a client waits up to 30 seconds after its upload, because the server may first have to wait for somebody who is silent.

An idle client waits for the next round without a limit.
