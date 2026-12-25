---
title: "Objectives and how they are enforced"
description: "Which property is protected against which threat, by which mechanism, and where."
---

| Objective | Threat | Mechanism | Enforced |
|---|---|---|---|
| Confidentiality of an update | Server reads a single update, or isolates it in the sum | Pairwise masks; defences A and B | In each client, before the upload |
| Confidentiality of a single update with recovery on | Server collects both secrets of a client, or uses different survivor lists | Encrypted shares, self mask, signed survivor list; for one round only | In each client, before it releases a share |
| Integrity and authenticity of key exchange messages | Server replaces a public value by its own | RSA-PSS over round, identifier and value | In each client, on the key list |
| Authentication of clients to each other | Server poses as a client or adds one | Signatures checked with the roster on disk | In each client, on both lists |
| Integrity of what a client trains on | Server sends different models or settings | Signed fingerprints of the exact bytes (defence B) | In each client, before the upload |
| Non-repudiation through evidence (extension) | Server denies having sent two models | Server signature on each round message | By anyone with the public keys |
| Confidentiality of stored private keys | Thief copies the key file | PBKDF2 and AES-256-GCM, file mode `0600` | When the file is written and loaded |

Notice the last column. Every protection of an update takes place **in the clients**. The server also checks formats, but these checks only keep a round orderly. They protect nobody, since the server is the adversary.

## What the words mean here

| Objective | In this system |
|---|---|
| Confidentiality | In one round, the server learns the sum of the updates and what follows from it, and nothing else about a single update. [A model rigged the same way for everyone](/docs/attack/same-model.html) can still make the sum itself give pictures away. With recovery on, the sum covers at least three updates. A stored private key cannot be read without its password |
| Authentication | A client accepts a key agreement value or a fingerprint only if it carries a valid signature of the client it claims to come from. The server cannot pose as a client or add one |
| Integrity | A changed key agreement value, fingerprint or key file is detected and rejected. With defence B, the clients upload only if all of them received the same round message, byte for byte |
| Non-repudiation (extension) | When the server signs its round messages, two different messages signed for the same round are a record that the server cannot deny, under the assumption that the clients are honest |

## Parsers are part of the defence

The server controls every byte that a client reads. A malformed message must end in an abort, never in a crash or an endless wait. [The tests for this](/docs/testing/hostile.html).

The [next page](/docs/security/arguments.html) argues why the mechanisms achieve these objectives.
