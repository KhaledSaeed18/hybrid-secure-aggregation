---
title: "Architecture"
description: "Six processes, three layers, and why the network code knows nothing about cryptography."
---

## The processes

<figure><img src="/figures/architecture.svg" width="400" height="252" alt="A server at the top is connected by TCP to five clients. Each client holds a private sample, an RSA signing key in a password-encrypted file and the roster of public keys. The server should learn only the sum of the updates." loading="lazy"><figcaption>The server, the five clients of the default, and what each client holds.</figcaption></figure>

Every connection ends at the server. That is why no message can be trusted merely because it arrived.

## The layers of the code

<figure><img src="/figures/code-layers.svg" width="400" height="176" alt="Four layers: scripts, socket layer, state machines, and mechanisms. The state machines know nothing about sockets." loading="lazy"><figcaption>Each layer knows only the one below it.</figcaption></figure>

- **Scripts** read keys and passwords, start the processes and print results.
- **The socket layer** moves framed messages over TCP on the local machine and enforces time limits.
- **The state machines**, one for the client and one for the server, are objects that take one message and return the messages to send. All protocol logic is here. This layer knows nothing about sockets.
- **The mechanisms** are modules with one job each: key agreement, masks, encoding, fingerprints, and so on.

## Why the separation

Protocol logic inside the network code would be shorter. There are three reasons against it:

1. **A whole round fits into one process.** A test can run an attacked round in milliseconds and change any message at an exact point.
2. **What is tested is what is demonstrated.** The same state machines run unchanged in separate real processes.
3. **The malicious server stays small.** It is the honest server with one method replaced: the one that chooses the round message for each client. Everything else about it is honest, which is exactly what makes the attack so quiet.

```python
def round_message_for(self, client_id: int) -> bytes:
    """Return the honest message for the target and a rigged one for the others."""
    if client_id == self.target_id:
        return super().round_message_for(client_id)
    ...
```
