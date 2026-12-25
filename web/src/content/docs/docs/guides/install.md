---
title: "Install and run"
description: "From nothing to a running attack in a few minutes."
---

You need Python 3 and a terminal. The project was developed and tested on macOS with Python 3.15.

## 1. Install

```bash
git clone https://github.com/KhaledSaeed18/hybrid-secure-aggregation
cd hybrid-secure-aggregation
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

The four libraries are pinned to exact versions. All commands in these guides run from the root of the repository with the environment active.

## 2. Look at one round, without any keys

```bash
python scripts/show_round.py --scenario attack-defence-b
```

This runs one round inside one process, with keys made in memory, and lists its messages.

## 3. Create the keys

```bash
python scripts/setup_keys.py --server-key
```

It asks for a password of at least 8 characters for each of the five clients and for the server, and writes [encrypted key files](/docs/crypto/key-files.html) and the list of public keys to `~/.secagg/`, outside the repository. With `--same-password` it asks once, which is convenient for trying things out. `--home DIR` or the environment variable `SECAGG_HOME` chooses another place.

`--server-key` is needed only for [signed evidence](/docs/extensions/evidence.html).

:::caution
Use passwords made for this purpose. Nothing here protects real data.
:::

## 4. Run the demonstration

```bash
python scripts/run_demo.py
```

It asks for the passwords, starts one server and one process for each client in each scenario, and prints what happened. The interesting part of the attack:

```
[2/5] attack: Suppression attack, no defence
  Server sent:                  the honest model to client 1, W1 = 0 and b1 = -1 to the others
  Clients that uploaded:        5 of 5
  Sum = true sum:               yes
  Sum = client 1's own update:  yes (at W1, b1, W2)
  Largest pixel error:          0.0e+00
```

Below these lines the program draws the picture that the server rebuilt beside the real one, in text.

## 5. Run the tests

```bash
python -m pytest
```

This takes a few minutes.

## Where to go next

- [All scenarios and what each shows](/docs/guides/scenarios.html)
- [Start the server and the clients yourself](/docs/guides/by-hand.html)
- [Run this web site on your computer](/docs/guides/simulation.html)
