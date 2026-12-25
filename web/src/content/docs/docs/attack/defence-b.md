---
title: "Defence B: compare before upload"
description: "The clients sign what they received and show it to each other. If two differ, nobody uploads."
---

**The idea in one sentence:** ask the others what they got *before* you give anything away.

## How it works

1. After receiving the round message, each client signs

   $$
   \text{Sign}_i\big( \texttt{secagg/fp/v1} \,\Vert\, r \,\Vert\, i \,\Vert\, h_i \,\Vert\, T_i \big)
   $$

   and sends it to the server.
2. The server returns the list of all fingerprints. It relays them but cannot forge them.
3. A client uploads only if **every** entry carries a valid signature of the client at that position and matches its own $h$ and $T$.

In the attack, the target sees four foreign fingerprints, and each of the others sees one. Everybody aborts. The server has nothing to add up.

## Why $T$ is signed as well

The key-list hash $T$ contains the fresh keys of this very run. Without it, the server could collect fingerprints in one run, and show them again in another run with the same round number after a client was restarted. With it, an old entry names an old $T$ and does not match.

## Why it must come before the upload

An upload cannot be taken back. A comparison *afterwards* would tell the clients that they have been robbed. The state machine enforces the order: with defence B on, the upload is called in one place only, directly after the check of the list.

## What the server can still do

It can withhold the list, or change it. Then the clients abort. That is a denial of service, which the server can have at any time, and it reveals nothing.

## What it guarantees, and what not

**Guaranteed:** agreement before any update leaves a client, and the attack becomes visible.

**The price:** one more exchange with the server, and one signature and $n$ verifications for each client. That is 457 bytes up and 2,285 bytes down, against 203,656 for the model.

**Missing:** proof. A client sees that something is wrong, but cannot show anybody that the *server* caused it. The [evidence extension](/docs/extensions/evidence.html) adds this.

## Why both defences are kept

| | Defence A | Defence B |
|---|---|---|
| Acts | silently, in the mathematics | openly, as a decision |
| Uploads in the attack | all | none |
| The server gets | noise | nothing |
| The clients notice | no | yes |
| Additional messages | none | one exchange |
| Fails if | SHA-256 collides | SHA-256 collides, a signature can be forged, or a check in the program is wrong |

They fail in different ways. Defence B is a decision in the program, and a mistake in one check could let an upload through. Defence A involves no decision: the masks simply do not cancel. Each can be switched on alone, and the tests examine each alone, because with both on, B acts first and would conceal a fault in A.

The authors of the paper call these defences heuristic and say that they do not stop all attacks. The [next page](/docs/attack/same-model.html) shows one that they do not stop.
