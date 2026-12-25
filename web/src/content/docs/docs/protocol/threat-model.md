---
title: "Who is trusted with what"
description: "The server is the adversary, the clients are honest, and the goals are stated exactly."
---

A security claim means nothing without saying against whom. This page does that.

## The parties

- **One server** and **$n$ clients** with the identifiers 1 to $n$. $n$ is 3 to 7, and 5 unless something else is chosen. The pages of this part describe five clients; [another page](/docs/protocol/clients.html) says what changes with another number.
- Clients connect only to the server. It relays everything one client sends to another. It can therefore read, drop, replay, reorder, duplicate or change any message.

## The adversary

**The server is malicious.** It follows no rules. It may send any bytes to any client, different bytes to different clients, and it may stop at any time. It chooses the model and the training settings. It is trusted with nothing except the sum.

**The clients are honest.** They follow the protocol and do not work with the server. This is a strong assumption, and [what happens without it](/docs/security/limits.html) is spelled out.

**An outsider** on the network can do no more than the server, which already sees and controls every byte.

Each client trusts its own disk. It holds the client's encrypted signing key and the *roster*, the list of the public signing keys of all clients. A client accepts a statement from another client only with a valid signature.

## The goals

1. **Confidentiality.** Each client's update stays hidden from the server. The server learns the sum.
2. **Authentication.** Clients know that a value comes from the client it names.
3. **Agreement on the round message.** This goal has an exact form:

> With defence B on, if any client uploads, then **all** $n$ clients of its roster signed the same fingerprint $h$ of the round message and the same hash $T$ of the key list for that round.

Defence A alone gives no agreement. It only keeps the sum hidden when clients disagree.

## Not goals

- **Availability.** A server can always stop a round. The protocol makes no attempt to prevent that, and a stopped round reveals nothing.
- **A correct result.** The server can return a false sum. The clients are protected against disclosure, not against a wrong model.
- **Protection from the sum itself,** or from comparing the sums of several rounds or runs.
- **A server that sends everyone the same malicious model.** [This limit is demonstrated](/docs/attack/same-model.html).
- **Lost clients.** In the basic protocol a missing client ends the round. An [optional extension](/docs/extensions/recovery.html) changes this.

## A limit of the demonstration

All processes run on one computer under one user. They only simulate separate machines. A real server could not read a client's disk; here that separation is a convention.
