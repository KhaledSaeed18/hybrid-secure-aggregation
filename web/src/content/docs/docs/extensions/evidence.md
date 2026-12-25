---
title: "Signed evidence"
description: "Turning a server's cheating into a record that anyone can check."
---

[Defence B](/docs/attack/defence-b.html) stops the attack, but leaves a client with nothing to show. It saw another fingerprint. Did the server send different models, or is this client lying? An optional extension answers this. It changes nothing when it is off.

## The server signs its messages

The server gets its own RSA-3072 signing key, and the clients hold the public half on disk. With every round message it sends the signature

$$
\text{Sign}_{\text{server}}\big( \texttt{secagg/model/v1} \,\Vert\, r \,\Vert\, T \,\Vert\, h \big) .
$$

- A client **refuses** a round message without a valid signature over its own $h$ and $T$.
- Each client passes the server's signature on, attached to its fingerprint, which grows from 457 to 841 bytes.

A cheating server now has a choice: sign two different messages for the same round, or fail to run a round at all.

## The record

A client that finds a different fingerprint in the list stores an *evidence record*.

<figure><img src="/figures/evidence-record.svg" width="400" height="312" alt="The record starts with a format name, the round number and the key-list hash T. Two statements follow, one for each of two clients. Each holds the client id, the fingerprint, the client's signature and the server's signature." loading="lazy"><figcaption>Two statements with two signatures each.</figcaption></figure>

| Field | Bytes |
|---|---|
| Format name `SECAGG-EV-v1` | 12 |
| Round number $r$ | 8 |
| Key-list hash $T$ | 32 |
| Statement 1: client id, $h$, client signature, server signature | 1 + 32 + 384 + 384 |
| Statement 2: the same for another client | 801 |
| Total | **1,654** |

Anyone with the roster and the server's public key can check it offline and without a password:

- the round and $T$ are the same in both statements;
- the two fingerprints are different;
- all four signatures are valid.

An honest server signs one round message per round. Two of them for the same round are proof of inconsistency.

```bash
python scripts/verify_evidence.py DIR/evidence-client1-round0.bin
```

## Why four signatures

Two server signatures alone are not enough. Someone could replay an old key list to an *honest* server that has been restarted, and collect a second signature for the same $r$ and $T$. The client signatures close this gap, because no honest client signs a fingerprint in such a replayed run.

## Two rules

- **Evidence is never needed for privacy.** Defence B alone decides whether a client uploads. Finding evidence, or failing to find it, changes no decision. Even an unexpected error while collecting it is caught and ignored.
- **Privacy is not touched by the evidence.** The record names two clients and the fingerprints of their messages, and nothing about their data.

## Limits

- **Best effort.** A server that withholds or damages the fingerprint list, or gives the clients different key lists, is still stopped, but leaves no record.
- **Honest clients.** Two clients that work together against an honest server that reuses round numbers after a restart could build a false record. A real deployment would keep the server's round counter on disk.
- **Same model for all.** Against [that attack](/docs/attack/same-model.html) there is nothing to record: the server signed one message.

## Is this non-repudiation?

In one narrow sense, yes. The server cannot deny that it signed two different messages for one round, as long as the clients are honest. The project claims no more than this.
