---
title: "Why it holds"
description: "Step-by-step arguments for each property, and the exact point where the attack slips past them."
---

These arguments are informal. They explain why we expect each property to hold, and are not proofs. They are written for five clients. Nothing in them depends on the number five except the counts.

## An honest round reveals only the sum

1. The server sees the Diffie-Hellman public values, but not the private exponents. Computing a shared secret from public values alone is the Diffie-Hellman problem, which is believed infeasible in this group.
2. The server cannot insert a public value of its own. It would need a valid signature under a key in the roster.
3. HKDF turns each secret into a key, and AES in counter mode turns the key into a mask. Without the key, the mask cannot be distinguished from random numbers.
4. Every upload contains four such masks. Seen alone, it looks like random numbers.
5. If the server adds only some of the uploads, the masks shared with the others remain. Only the sum of all five is free of masks.

The server can add the uploads in any way it likes, but the total is the only combination in which the masks vanish. It learns the sum and whatever follows from the sum. This protection is *computational*, since the masks come from AES and not from a true random source.

## The attack succeeds without defences

The argument above does not fail in the attack. The server does learn only the sum. But it has chosen the models so that four of the five terms are zero at the attacked positions, and the sum of one update and four zeros is that update.

Masking guarantees nothing about *what* is summed. No primitive is broken, and the clients notice nothing. The missing property is **agreement on the round message**.

## Defence A turns the sum into noise

1. The mask key depends on the shared secret and on the fingerprint of the client's own round message.
2. If the target and another client received different messages, their fingerprints differ, unless the server has found a collision in SHA-256.
3. HKDF then gives them two unrelated keys. One client adds one mask, and the other subtracts a different one.
4. For each of the four pairs with the target, the difference of two unknown masks remains in the sum.

The server knows neither mask of any such pair, so it cannot remove this remainder. The four other clients received equal messages, so their masks with each other cancel, but their masks with the target do not. Their partial sum is hidden as well.

## Defence B stops every upload

Suppose that a client uploads with defence B on. Then this chain must hold:

1. The client accepted a list of five entries, and entry $j$ verified under the roster key of client $j$.
2. The verified bytes were built from the client's own round number, $h$ and $T$. Client $j$ therefore signed exactly these values, because only client $j$ holds its private key.
3. An honest client signs only the fingerprint of the message that it received, and only one in a round.
4. All five clients therefore signed the same $h$. By collision resistance, they received the same round message.
5. The client trains on the bytes that it hashed, because it accepts no second round message.

If the server sends different messages, at least one entry cannot match, for every client. Each aborts before its upload. The switches, the state machine and the position rule are links of this chain. Without any one of them it would break.

## Replayed messages do not help

A signed message stays valid forever as a signature, so the server may try to reuse one.

**An old fingerprint** names its round number and its $T$. While a client keeps running, it accepts only growing round numbers. If it was restarted, its counter is lost and the server can repeat a number. But the client has created a new Diffie-Hellman key, so $T$ is different and the old signature does not match.

**An old key advert** is refused for its round number in the same way. After a restart with a repeated number, a client could accept old adverts of the others. This gives the server nothing it can use. Without recovery it never knew the private exponents of these values, and the client's own new key makes all masks new. With recovery it may know an old mask exponent, but never an old channel key: the shares do not decrypt, and the client aborts before it uploads. With defence B on, the others would also have to sign the new $T$, which they do not do.

## Recovery reveals one sum per round

With [recovery](/docs/extensions/recovery.html) on, the server is given secrets on purpose, so the argument must be made again.

1. The shares are encrypted under channel keys that the server never obtains. It learns only the shares that clients release.
2. Rebuilding a secret takes three shares, and every client releases, for each other client, one kind of share only.
3. A client releases shares only for a survivor list that at least three clients signed. Two different lists would need six signatures from five clients, and an honest client signs one list only. So all releases of a round belong to one list.
4. For a survivor, the server therefore obtains the seed and never the mask key. For a missing client, it obtains the mask key and never the seed. An upload that arrives late is still hidden by its self mask.
5. The list has at least three survivors, so the only sum without masks is a sum of at least three updates.

This argument covers one round. It [does not extend to several](/docs/extensions/recovery-limit.html).

## Other numbers of clients

Each client takes $n$ from its own roster and checks every list against it, so the server cannot make a client count fewer clients than its roster has. An upload carries $n - 1$ pairwise masks, only the sum of all $n$ is free of them, and with defence B all $n$ clients signed the same $h$. For recovery, $2t > n$ holds for every allowed $n$, and every sum covers at least $t$ updates: three with four or five clients, four with six or seven.

The tests check this for every number: every form of the attack with no defence and with each defence alone, and every set of missing clients up to $n - t$ and one more.
