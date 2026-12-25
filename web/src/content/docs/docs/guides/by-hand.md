---
title: "Start every party yourself"
description: "One terminal for the server, one for each client. The best way to see that these are separate programs."
---

[Create the keys](/docs/guides/install.html) first. Then open six terminals, each in the repository with the environment active.

## An honest round

The server, on port 9000:

```bash
python scripts/run_server.py --port 9000
```

Then in each of the other terminals one client, with the ids 1 to 5:

```bash
python scripts/run_client.py --id 1 --port 9000
```

Each client asks for its password. The server prints for how many clients it waits. When the last one has arrived, the round runs in an instant.

## An attack

```bash
python scripts/run_server.py --port 9000 --attack suppression --target 1
```

With the usual clients, defence B stops it. To see it succeed, switch both defences off on every client and tell the server not to wait for fingerprints:

```bash
python scripts/run_server.py --port 9000 --attack suppression --target 1 --no-fingerprints
```

```bash
python scripts/run_client.py --id 1 --port 9000 --no-defence-a --no-defence-b
```

For another number of clients, start the server with `--clients N`. All clients must use the same switches. With mixed settings honest masks fail to cancel.

| Option of the client | Effect |
|---|---|
| `--no-defence-a` | Masks are not bound to the message |
| `--no-defence-b` | No comparison before the upload. The server needs `--no-fingerprints` |
| `--signed --evidence DIR` | Accept only signed round messages, and write a record to `DIR` |
| `--recovery` | Take part in rounds that can finish without a few clients |
| `--crash before-upload`, `--crash after-upload` | Disappear at this point, for demonstrations of recovery |

The server never tells the clients which switches to use. [Why](/docs/protocol/rules.html).

## Evidence by hand

Start the server with `--signed` and an attack, and all clients with `--signed --evidence DIR`. Then check a record. This needs no password, because only public keys are used:

```bash
python scripts/verify_evidence.py DIR/evidence-client1-round0.bin
```

## Recovery by hand

Start the server and all clients with `--recovery`, and one client with `--crash before-upload` as well. The server waits for the survivors, removes the masks of the lost client and prints the round as completed.
