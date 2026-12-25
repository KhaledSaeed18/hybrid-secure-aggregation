---
title: "Three to seven clients"
description: "Why three, why seven, and why the number never comes from the server."
---

The number of clients is chosen when the keys are set up. Five is the default: few enough to follow by hand, and enough to show the attack.

## The limits

**At least three.** With two clients there is nothing to hide: each update follows from the sum and the other one. Three is a lower limit and not advice. With three clients, an update hides among only two others.

**At most seven.** Eight clients could reach a sum of exactly $2^{31}$, which [decodes with the wrong sign](/docs/protocol/encoding.html).

## The number comes from the roster

A client takes $n$ from its own roster and from nowhere else. The server names the number and the ids in the round message, but the client only compares. Every list must have exactly $n$ entries. A client whose roster has another number aborts at the key list, before anything is uploaded.

If the server could say "this time you are only two", it could shrink the crowd in which an update hides.

**A damaged roster.** A roster that lost an entry must not pass as a smaller one. So a roster for 3, 4, 6 or 7 clients states its size, and one without that field must have exactly five entries. Each number has exactly one valid form.

## What grows with $n$

| | Grows by |
|---|---|
| Masks per client | $n - 1$, one for each other client |
| Key list | 777 bytes per client |
| Fingerprint list | 457 bytes per client |
| Round message | 1 byte per client |
| Traffic of each client | 1,235 bytes per added client |
| Evidence record | nothing: always 1,654 bytes |
| Threshold of recovery | [3 or 4](/docs/crypto/shamir.html#the-threshold) |

$T$ and $h$ both include the number, so a signature from a round with another number never verifies.

## If the parties disagree

- **A client has another number than the server.** It aborts at the key list, the first message whose length depends on $n$.
- **The server expects more clients than there are.** It waits, and no round begins.
- **The server expects fewer.** A client with a higher id is turned away. The others abort if their roster is larger too.
- **A malicious server gives each client a list of the length it expects.** A sum becomes readable only for a group whose members all have the same roster and all took part. That is then an ordinary round of that group.

## A limit across runs

Two honest runs with 5 and 4 clients, the same starting model and the same data differ by exactly one update:

$$
(u_1 + u_2 + u_3 + u_4 + u_5) - (u_1 + u_2 + u_3 + u_4) = u_5 .
$$

No attack is needed, and neither defence sees anything wrong. Runs with 7 and 5 clients give the sum of the updates of 6 and 7. The server cannot change the number, but it chooses the model, so it can use every change that somebody makes. In this demonstration the model and the pictures are always the same, so the limit always applies. A test shows the subtraction and rebuilds the picture.

The guarantee of the design is a guarantee for **one round**.
