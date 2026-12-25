---
title: "When something goes wrong"
description: "Messages of the programs and what to do about them."
---

| Message | Meaning | What to do |
|---|---|---|
| `… already exists (use --overwrite to replace the keys)` | There is a set-up already | Keep it, or add `--overwrite`. The old keys are then lost |
| `cannot read the roster file` | There are no keys in the key directory | Run `setup_keys.py`, or give the right `--home` |
| `client 5: authentication failed` | Wrong password, or a damaged key file | Type it again. A forgotten password cannot be recovered: make a new set-up |
| `each password must have at least 8 characters` | Too short | Choose a longer one |
| `the key directory must be outside the source tree of this project` | Keys in the repository could be committed by mistake | Choose another `--home` |
| `… is accessible by group or others; it must have mode 0700` | Other users could read the keys | `chmod 700` on the directory |
| `client 6 is not in the roster of 5 clients` | The id is larger than the set-up | Use an id from the roster, or make a set-up for more clients |
| `dropout recovery needs at least 4 clients` | With three clients [nobody may be missing](/docs/crypto/shamir.html#the-threshold) | Use four or more |
| `this scenario is defined for 5, 6, 7 clients, not for 4` | The title would not be true for this number | Choose another scenario or number |

## The round aborts although nobody attacks

- Do all clients use the same switches?
- Does the server wait for fingerprints that the clients do not send? With `--no-defence-b` on the clients, it needs `--no-fingerprints`.
- Did all parties start with `--recovery`, or none?
- Do all clients read the roster of the *same* set-up?

## The web site does not start

`run_web.py` needs the built pages. Run the two `npm` commands of [the guide](/docs/guides/simulation.html) first.

## A warning about deprecated Diffie-Hellman

The library marks finite-field Diffie-Hellman as deprecated. The group [was chosen on purpose](/docs/crypto/diffie-hellman.html#why-not-elliptic-curves), and the version of the library is pinned.
