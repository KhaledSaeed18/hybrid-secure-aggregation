# Hybrid Secure Aggregation for Federated Learning with a Guard Against Model Inconsistency

A pairwise-masking secure aggregation protocol built from standard cryptographic primitives, a published attack against it, and two defences.

**Author:** Khaled Saeed ([@KhaledSaeed18](https://github.com/KhaledSaeed18))

> **Status: under construction.** The protocol design is written. The code is being built module by module, so the full demonstration cannot be run yet.

## What it is

Secure aggregation lets a server learn the **sum** of the private updates of several clients without learning any single update. Each pair of clients agrees on a secret and expands it into a random mask. One adds the mask, the other subtracts it, and the masks cancel only in the sum.

A malicious server can defeat this by sending different models to different clients, so that all but one client contribute zero (Pasquini, Francati and Ateniese, "Eluding Secure Aggregation in Federated Learning via Model Inconsistency", ACM CCS 2022, [arXiv:2111.07380](https://arxiv.org/abs/2111.07380)). This project:

1. builds the masking protocol from standard primitives, for one server and five clients;
2. reproduces that attack against it;
3. adds and tests two defences described in the same paper.

It is a hybrid cryptographic application:

| Family | Mechanism | Job |
|---|---|---|
| Asymmetric | Diffie-Hellman, 3072-bit group 15 of RFC 3526 | A shared secret for each pair of clients |
| Asymmetric | RSA-3072 signatures with PSS | Authenticates key-agreement values and fingerprints |
| Symmetric | AES-256 in CTR mode | The keystream used as the mask that hides each update |
| Symmetric | AES-256-GCM with PBKDF2 | Encrypts each stored private key |
| Hash | SHA-256, HKDF | Fingerprint of the round message; mask key derivation |

The full design, with every byte layout and the reason for each parameter, is in [docs/design-spec.md](docs/design-spec.md).

## What it does not protect against

The defences mitigate model inconsistency only. The authors of the paper call them heuristic and say they do not stop all attacks; this project claims the same. The system does not protect against a server that sends the same malicious model to every client, returns a false sum, or stops the protocol, or against what the sum itself reveals. A round stops if any client is missing.

## Install

Needs Python 3 and the libraries in `requirements.txt` (exact versions are pinned).

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

## Run the tests

```bash
.venv/bin/python -m pytest
```

## Run the demonstration

To be written with the code.

## Layout

```
src/secagg/    the protocol code
tests/         tests, one file per module
scripts/       key setup and the demonstration
docs/          the protocol design
```

## Keys and secrets

Private keys are generated on the machine at setup and stored only in password-encrypted key files, in a directory outside this repository. No key, key file or password is ever committed.
