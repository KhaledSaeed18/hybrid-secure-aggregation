---
title: "Results: three to seven clients"
description: "Every scenario for every number of clients, and proof that the default did not change."
---

## The default did not change by accident

Making the number of clients selectable touched nearly every module. It could easily have changed the default. So, before any code was changed, the SHA-256 hash of **every message** of all eighteen scenarios of that time was recorded, with every source of randomness replaced by a fixed sequence. After the change, all messages were the same, byte for byte. An independent reviewer rebuilt the earlier version and recorded the hashes again. The file was identical.

## The attacks

For three to seven clients, every scenario ran for every target wherever it is defined, and ended as the design predicts. Each row covers 25 rounds: every target for every number of clients ($3 + 4 + 5 + 6 + 7 = 25$).

| Attack | No defence | Defence A alone | Defence B alone |
|---|---|---|---|
| [Suppression](/docs/attack/suppression.html) | 25 rebuilt, pixel error 0 | 25 useless sums | 25 without upload |
| [Learning rate 0](/docs/attack/variants.html) | 25 rebuilt, pixel error 0 | 25 useless sums | 25 without upload |
| [Different numbers of steps](/docs/attack/variants.html) | 25 rebuilt, pixel error 0 | 25 useless sums | 25 without upload |

Where defence B stopped a round, the test also checked *why*: every client had received the fingerprint list, and aborted because another client had received a different round message. A wrong number of clients would also have given no upload, so this check matters.

## Recovery

Recovery was tested for four to seven clients, for every set of missing clients up to $n - t$ and one more, lost before and after the upload.

| Clients | Additional bytes per client and round |
|---|---|
| 4 | 10,215 |
| 5 | 12,962 |
| 6 | 15,709 |
| 7 | 18,456 |

Without recovery, one client sends and receives 412,215 bytes in a round with three clients and 417,155 with seven. Each added client adds 1,235 bytes.

## With real processes

Every scenario also ran with real processes for each number for which it is defined, 85 runs in all, and all ended as predicted.

## The same model for everyone

With the published seed, the server rebuilt the pictures of these clients, each with pixel error 0:

| Clients in the run | Alone in a bin |
|---|---|
| 3 | 1, 2, 3 |
| 4 | 1, 2, 3, 4 |
| 5 | 1, 2, 4 |
| 6 | 1, 2, 4, 6 |
| 7 | 1, 2, 4, 6, 7 |

For the target 3 or 5 of five clients, the server's picture is a mixture of both. The largest pixel error is 0.39 against the picture of client 3 and 0.61 against that of client 5. From each lone picture the server also recovered the label and recomputed the client's encoded update bit for bit. [Over 200 seeds](/docs/attack/same-model.html#how-often-it-works).

## The limit across runs

Two honest runs with $n$ and $n-1$ clients rebuilt the picture of client $n$ with pixel error 0, for every $n$ from four to seven. [Why](/docs/protocol/clients.html#a-limit-across-runs).
