---
title: "Run the scenarios"
description: "The nineteen scenarios by name, with the options that change them."
---

```bash
python scripts/run_demo.py --scenario NAME [NAME ...]
```

## Attack and defences

| Name | What it shows |
|---|---|
| `honest` | The server learns the exact sum of all the updates |
| `attack` | [Suppression](/docs/attack/suppression.html): the sum is the update of one client, and the server rebuilds its picture |
| `attack-defence-a` | [The masks no longer cancel](/docs/attack/defence-a.html): the sum is useless |
| `attack-defence-b` | [The fingerprints disagree](/docs/attack/defence-b.html): nobody uploads |
| `attack-both` | Both defences on. B acts first |
| `lr-attack` | [The second form](/docs/attack/variants.html), which changes only the learning rate |
| `lr-attack-defence-a`, `lr-attack-defence-b` | The same against each defence |
| `same-model` | [A limit](/docs/attack/same-model.html): the same rigged model for everyone |

## Evidence

| Name | What it shows |
|---|---|
| `honest-signed` | Signed round messages, and no record |
| `attack-evidence` | Nobody uploads, and each client writes a valid [record](/docs/extensions/evidence.html) |

These two need a server key (`setup_keys.py --server-key`).

## Recovery

| Name | What it shows | Clients |
|---|---|---|
| `recovery` | Nobody is missing: the exact sum of all | 4 to 7 |
| `recovery-one-missing` | The exact sum of the others | 4 to 7 |
| `recovery-two-missing` | The exact sum of the others | 5 to 7 |
| `recovery-three-missing` | Too many are missing: no sum | 4 to 6 |
| `recovery-lost-after-upload` | A client that uploads and then disappears stays in the sum | 4 to 7 |
| `recovery-attack-defence-a`, `recovery-attack-defence-b` | The attack fails as it does without recovery | 4 to 7 |
| `recovery-difference` | [A limit](/docs/extensions/recovery-limit.html): the difference of two sums | 4 to 7 |

## Options

- `--target N` chooses the attacked client. Try `same-model` with `--target 3` to see a mixture of two pictures.
- `--local-steps N` lets every client train 1 to 10 steps.
- `--same-password` asks once, if all key files have the same password.
- `--home DIR` uses another key directory.

The exit status is 0 only if every scenario gave the result that the design expects. A scenario that demonstrates a limit prints `limit shown`.

## Another number of clients

```bash
python scripts/setup_keys.py --server-key --clients 7 --overwrite
```

`--overwrite` replaces the existing keys and deletes the key files of clients above the new number. **The old keys are lost.** `run_demo.py`, `run_training.py`, `run_client.py` and `verify_evidence.py` then take the number from the new roster. `run_server.py` does not read the roster: start it with `--clients 7`. `show_round.py` and the web site always show five clients.
