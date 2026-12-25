---
title: "Results: the nineteen scenarios"
description: "What the design predicts and what was observed, for every scenario of the demonstration."
---

The design predicts the outcome of nineteen scenarios. All were run with `run_demo.py`, each with six real processes connected over TCP: one server and five clients.

## Without recovery

| Scenario | Defences | Expected | Uploads | Observed |
|---|---|---|---|---|
| Honest | A and B | Exact sum | 5 | Sum equal to the true sum |
| Suppression | none | Target's update; picture rebuilt | 5 | Equal to the target's update; picture rebuilt |
| Suppression | A | Useless sum | 5 | Neither the true sum nor the target's update |
| Suppression | B | No upload | 0 | Round aborted |
| Suppression | A and B | No upload; B acts first | 0 | Round aborted |
| Learning rate 0 | none | Target's update at all positions | 5 | Equal to the target's update; picture rebuilt |
| Learning rate 0 | A | Useless sum | 5 | Neither the true sum nor the target's update |
| Learning rate 0 | B | No upload | 0 | Round aborted |
| Honest, signed | A and B | Exact sum, no record | 5 | Sum equal to the true sum; 0 records |
| Suppression, signed | A and B | No upload, records | 0 | Round aborted; 5 valid records |
| Same rigged model for all | A and B | Exact sum, three pictures (a limit) | 5 | Sum equal to the true sum; pictures of clients 1, 2 and 4 rebuilt |

The rows with one defence are the most important. Only they show that each defence works without the other.

## What "equal" means

The server's sum is compared with the sum of the encoded updates that the clients really used, **as integers and without any tolerance**. The comparison covers all 25,450 positions in the honest rounds and in the learning-rate attack. In the suppression attack, the comparison with the target covers the 25,440 attacked positions.

## With recovery

A lost client is a real process that closes its connection at the chosen moment.

| Scenario | Defences | Expected | Uploads | Observed |
|---|---|---|---|---|
| Nobody missing | A and B | Exact sum of five | 5 | Sum equal to the true sum of five |
| One lost before its upload | A and B | Exact sum of four | 4 | Equal to the sum of clients 1, 2, 4 and 5 |
| Two lost before their uploads | A and B | Exact sum of three | 3 | Equal to the sum of clients 1, 3 and 4 |
| Three lost | A and B | No sum | 2 | Round aborted |
| One lost after its upload | A and B | Exact sum of five | 5 | Sum equal to the true sum of five |
| Suppression | A | Useless sum | 5 | Neither the true sum nor the target's update |
| Suppression | B | No upload | 0 | Round aborted |
| Two rounds, one client dropped from the second | A and B | Difference is one update (a limit) | 5, then 4 counted | Equal to the update of client 1 at every position; picture rebuilt |

All nineteen agree with the design. Two of them are *negative* results that we wanted to show and not only to state: [the difference of two rounds](/docs/extensions/recovery-limit.html) and [the same model for everyone](/docs/attack/same-model.html).

## A real output

```
scenario             uploads  completed = true sum   = target only  as expected
-------------------------------------------------------------------------------
honest                     5  yes       yes          -              yes
attack                     5  yes       yes          yes            yes
attack-defence-a           5  yes       no           no             yes
attack-defence-b           0  no        -            -              yes
same-model                 5  yes       yes          -              limit shown
```

[How to run each of them](/docs/guides/scenarios.html).
