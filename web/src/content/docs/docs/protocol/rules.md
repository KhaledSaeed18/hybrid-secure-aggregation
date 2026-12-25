---
title: "The rules that make it hold"
description: "A correct defence can still be bypassed through the protocol around it. Five rules prevent that."
---

Each defence is a simple idea. What makes it work is that nothing around it offers a way past. These five rules were written into the design before the code, and two of them close holes that a review found in the first draft.

## 1. One legal message in each state

<figure><img src="/figures/client-states.svg" width="400" height="310" alt="The states of a client: idle, wait for the key list, wait for the round message, wait for the fingerprint list, wait for the result. Each accepts one message type. During a round, anything else, a failed check or a timeout leads back to idle through an abort." loading="lazy"><figcaption>The states of a client, and the only message accepted in each.</figcaption></figure>

| State | Legal message | Then |
|---|---|---|
| `IDLE` | `ROUND_START` with a greater number | Send `KEY_ADVERT` |
| `WAIT_KEY_LIST` | `KEY_LIST` | Check, compute $T$ |
| `WAIT_ROUND_MSG` | `ROUND_MSG` | Compute $h$, check. With defence B: send `FINGERPRINT`. Without: train and upload |
| `WAIT_FP_LIST` | `FINGERPRINT_LIST` | Check, then train and upload |
| `WAIT_RESULT` | `RESULT` | Decode, back to `IDLE` |

During a round, anything else, a failed check or a timeout aborts it. In `IDLE`, other messages are ignored.

*Without this rule* the server could send the honest model, let the clients compare fingerprints, and then send a second model for training. Here the second round message arrives in a state that does not accept it.

On an abort the client erases its round secrets, sends `ABORT`, uploads nothing, and returns to `IDLE`.

## 2. Round numbers only grow

A client refuses a round number that is not greater than the last one it accepted, even if that round was aborted. Signatures from an old round therefore have no value in a new one.

The counter is held in memory and is lost on a restart. Fresh Diffie-Hellman keys cover this case: they change $T$, and an old signature names the old $T$.

## 3. The server cannot set a switch

The defences are on by default and are set only when a client starts, from its own command line. If the server could negotiate them, it would simply turn them off. The same holds for every constant and for the [number of clients](/docs/protocol/clients.html).

## 4. Signatures are checked over rebuilt bytes

To verify entry $j$ of a list, a client builds the signed bytes from its *own* round number and the position $j$. For a fingerprint it also uses its own $h$ and $T$, never the received ones.

*Why the position matters:* the server could answer client 1 with five copies of client 1's own fingerprint. Every signature would be genuine, every value would match, and the attack would pass with defence B on. Because position 2 must hold a statement *of client 2*, the copies are worthless.

## 5. An abort never depends on private data

Every check that a client makes uses only public data: the bytes it received and its own constants. [The limits on the weights](/docs/protocol/round-message.html#why-the-limits-on-the-values) make sure that training itself can never fail because of a picture.

## The numbered rules

The [protocol design](/docs/reference/design-spec.html) numbers all rules from DS-1 to DS-30, and the code and the tests refer to these numbers. The five above are DS-13, DS-8, DS-1, the checks of section 6, and DS-15.
