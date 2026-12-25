---
title: "Recovery from lost clients"
description: "How a round can finish without a client that disappeared, and why this needs secret sharing, a second mask and a signed list."
---

In the basic round, one client that disappears ends the round. Its masks remain in the uploads of the others, and the server cannot compute them. This optional extension lets the round finish. It follows the protocol of Bonawitz et al. ([Bonawitz et al., 2017](/docs/project/references.html#bonawitz2017)) and is the most involved part of the project, so this page builds it up one problem at a time.

It is **off by default**, for [a reason](/docs/extensions/recovery-limit.html).

## Problem 1: the masks that stay behind

Client 3 has agreed on masks with everybody and disappears before its upload. The sum of the others contains $m_{13}$, $m_{23}$, $-m_{34}$ and $-m_{35}$, and no counterpart.

**Solution: share the mask key.** Every client splits its private Diffie-Hellman exponent $x_i$ into [shares](/docs/crypto/shamir.html), any three of which rebuild it, and gives one to each client. If client 3 is lost, the server collects three shares, rebuilds $x_3$, computes its masks and removes them.

## Problem 2: the server that cries wolf

What if the server only *says* that client 3 is lost? It rebuilds $x_3$ and then receives the upload of client 3 after all. Now it can remove every mask from it and read the update.

**Solution: a second mask.** Each client draws a random *seed* $b_i$ of 32 bytes and adds another mask that no other client shares:

$$
y_i = q_i + \text{self}_i + \sum_{j>i} m_{ij} - \sum_{j<i} m_{ij} \pmod{2^{32}} .
$$

The seed is shared in the same way. What the server needs then depends on the client:

| Client | The server needs | To remove |
|---|---|---|
| Uploaded | the **seed** $b_i$ | its self mask |
| Lost | the **mask key** $x_i$ | the pairwise masks that it left in the others |

The security of the whole extension rests on one rule:

> For each client, a share holder releases the share of the seed **or** the share of the mask key, never both.

A server with both secrets of one client could unmask its upload.

## Problem 3: shares that pass through the server

The clients can send each other shares only through the server, which must not read them.

**Solution: [an encrypted channel](/docs/crypto/share-channel.html).** Each client publishes a second Diffie-Hellman value under the same signature. AES-256-GCM encrypts the shares under keys from that second exchange. The two keys must be separate, because the server rebuilds the first one on purpose.

## Problem 4: different stories for different clients

Clients release shares according to a list of survivors, and that list comes from the server. It could tell some clients "3 is lost" and others "4 and 5 are lost".

Even honest clients could then be played against each other. Five clients release at most two shares of mask keys each, ten in all. To isolate the sum of only two updates the server needs the mask keys of the three others, which takes nine shares. Nine is less than ten.

**Solution: sign the list.** Each client signs *one* list per round. It releases shares only when it sees valid signatures of at least $t$ clients on **exactly the list that it signed itself**. Two different lists would need $2t$ signatures, and $2t > n$. So all shares of a round belong to one list, and that list has at least $t$ survivors.

| Clients | Smallest sum without signatures | With signatures |
|---|---|---|
| 4 | 3 | 3 |
| 5 | **2** | 3 |
| 6 | 3 | 4 |
| 7 | **2** | 4 |

A search over all possible assignments of lists to clients gave the middle column.

## The round

<figure><img src="/figures/recovery-flow.svg" width="400" height="438" alt="A round with recovery in which client 3 is lost before its upload. After the uploads the server sends the list of survivors, collects signatures, sends them back, and receives shares. It removes the remaining masks and sends the sum of the four survivors." loading="lazy"><figcaption>A round in which client 3 is lost before its upload.</figcaption></figure>

| Message | Sent by | Bytes | Purpose |
|---|---|---|---|
| `SHARES` | Each client | 3,193 | Four encrypted share pairs, one for each other client |
| `SHARE_LIST` | Server | 3,192 | The four pairs addressed to the receiver |
| `SURVIVORS` | Server | 13 | Who uploaded, as five flags |
| `SURVIVOR_SIG` | Each survivor | 398 | Signature over the round, $T$ and the flags |
| `UNMASK_REQUEST` | Server | 1,933 | The flags with the collected signatures |
| `UNMASK_SHARES` | Each survivor | 1,929 | One share for each of the five clients |

1. **Keys and shares.** The key advert grows from 777 to 1,161 bytes for the second public value. Each client sends its encrypted shares and opens those of the others.
2. **Round message and fingerprints** as before. All $n$ clients are still required up to here.
3. **Upload,** with the self mask in it. From now on the server goes on when at least $t$ clients have answered.
4. **The list is frozen.** An update that arrives later is discarded.
5. **Signatures** on the list go to the server and back to the survivors.
6. **Release.** Each survivor sends one share for each client, and erases all shares at once.
7. **Unmasking.** The server removes the self mask of every survivor and the masks between survivors and lost clients. What remains is the exact sum of the survivors.

## The states with recovery

| State | Legal message | Then |
|---|---|---|
| `WAIT_KEY_LIST` | `KEY_LIST` | Check, compute $T$, send `SHARES` |
| `WAIT_SHARE_LIST` | `SHARE_LIST` | Open all entries or abort |
| `WAIT_ROUND_MSG`, `WAIT_FP_LIST` | as before | After the upload go to `WAIT_SURVIVORS` |
| `WAIT_SURVIVORS` | `SURVIVORS` | Check, sign once |
| `WAIT_UNMASK_REQUEST` | `UNMASK_REQUEST` | Check, release once, erase the shares |
| `WAIT_RESULT` | `RESULT` | Decode |

A client aborts if its own flag is 0, if fewer than $t$ flags are set, or if a second list or request arrives.

## The server checks what it rebuilds

- A rebuilt mask key must give the public value that the client signed: $2^{x} \bmod p = \text{pub}$.
- A fourth or fifth share must lie on the same polynomial as the first three.
- A rebuilt seed must fit into 32 bytes.

A subtle trap waits here. A number with a leading zero byte has a shorter natural encoding, which would give another key and leave a mask in the sum, in about one case of 256. Both values are padded to their full width, and a test constructs such a case on purpose.

## What it costs

Every client sends and receives 12,962 additional bytes per round with five clients, also when nobody is missing: 10,215 with four, 15,709 with six and 18,456 with seven. The computing time of a round about doubles, from 21.5 to 44.9 ms in one process.

## How the defences change

**Defence B** is unchanged. The comparison takes place before anyone may be missing.

**Defence A** becomes slightly weaker. It now covers a disagreement *among the survivors*. A server could give one model to three clients and another to two, declare the two missing, and obtain the correct sum of the three. No single update is exposed by that.

The real price appears [across rounds](/docs/extensions/recovery-limit.html).
