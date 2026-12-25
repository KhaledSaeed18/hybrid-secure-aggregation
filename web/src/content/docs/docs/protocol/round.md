---
title: "One round, step by step"
description: "The eight messages of a round, what each is for, and what a client checks before it goes on."
---

This page follows the basic round, without extensions, with five clients.

<figure><img src="/figures/round-flow.svg" width="400" height="308" alt="Eight messages between server and clients: ROUND_START, KEY_ADVERT, KEY_LIST, ROUND_MSG, FINGERPRINT, FINGERPRINT_LIST, MASKED_UPDATE and RESULT, with their sizes. The two fingerprint messages belong to defence B." loading="lazy"><figcaption>The eight messages of one round. The shaded steps 5 and 6 exist only with defence B.</figcaption></figure>

| | Message | Sent by | Bytes | Purpose |
|---|---|---|---|---|
| 1 | `ROUND_START` | Server | 8 | Opens the round and gives its number |
| 2 | `KEY_ADVERT` | Each client | 777 | Fresh Diffie-Hellman public value, signed |
| 3 | `KEY_LIST` | Server | 3,885 | The five signed public values |
| 4 | `ROUND_MSG` | Server | 203,656 | The model and all training settings |
| 5 | `FINGERPRINT` | Each client | 457 | Signed hash of the round message and of the key list |
| 6 | `FINGERPRINT_LIST` | Server | 2,285 | The five signed fingerprints |
| 7 | `MASKED_UPDATE` | Each client | 101,809 | The update, hidden by four masks |
| 8 | `RESULT` | Server | 101,808 | The sum modulo $2^{32}$ |

You can watch these messages in the [simulation](/simulation.html).

## Step 0: start

The server sends the round number $r$. A client refuses a number that is not greater than the last one it accepted.

## Step 1: key agreement

Each client $i$ makes a new Diffie-Hellman key pair and sends its public value with the signature

$$
\text{Sign}_i\big( \texttt{secagg/kex/v1} \,\Vert\, r \,\Vert\, i \,\Vert\, \text{pub}_i \big).
$$

The server returns the list of all five. For each position $j$ the client checks that:

- the entry names client $j$ and the round $r$;
- the public value lies between 2 and $p-2$;
- the signature is valid under the key of client $j$ in the client's *own* roster;
- its own entry is byte for byte what it sent.

Then it computes the **key-list hash**

$$
T = \text{SHA-256}\big( \texttt{secagg/keys/v1} \,\Vert\, r \,\Vert\, 1 \,\Vert\, \text{pub}_1 \,\Vert\, \cdots \,\Vert\, n \,\Vert\, \text{pub}_n \big).
$$

$T$ names this one run of this one round, because it contains a fresh random value from everybody.

## Step 2: the round message

The client hashes the bytes it received, which gives the **fingerprint** $h$. Only then does it look inside and [check the content](/docs/protocol/round-message.html).

## Step 3: comparison (defence B)

Each client signs $r$, its id, $h$ and $T$. The server returns the list of all five fingerprints. The client goes on only if every entry is valid **and equal to its own**. This step must end before any upload. An uploaded update cannot be taken back.

## Step 4: training, encoding, masking

The client [computes its update](/docs/foundations/neural-network.html), turns it into [integers](/docs/protocol/encoding.html), and [adds or subtracts](/docs/protocol/masking.html) the four masks that it shares with the others.

## Step 5: the sum

The server adds the five uploads modulo $2^{32}$ and returns the raw sum. Every client decodes it by itself. The masks are gone, because each was added once and subtracted once.

Afterwards every client erases its Diffie-Hellman key and everything derived from it, and waits for a round with a greater number.

## Nothing here is encrypted

No message of the basic round is encrypted, on purpose. Public values and fingerprints are not secret and need only signatures. The update is hidden by its masks. Encryption would add nothing against a server that is the receiver of every message. Only [recovery](/docs/extensions/recovery.html) sends something that the server must not read.

## Two messages outside the list

A client introduces itself once with `HELLO`. Either side ends a round with `ABORT`. An `ABORT` carries no reason: the reason goes to the client's local log, and the server learns nothing from it.

## Traffic

Without recovery, one client sends and receives 414,685 bytes in a round of five. Nearly all of it is the model on the way out and the update and the sum on the way back. The whole cryptographic overhead of keys and fingerprints is 7.4 kB.
