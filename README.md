[![secagg: a server that can add, but not read](docs/brand/banner.jpg)](https://secagg.khaledsaeed.tech/)

# Hybrid Secure Aggregation for Federated Learning with a Guard Against Model Inconsistency

[![Web site](https://img.shields.io/website?url=https%3A%2F%2Fsecagg.khaledsaeed.tech&label=web%20site&up_message=online&down_message=offline&style=flat-square&labelColor=041E13&up_color=2F7550)](https://secagg.khaledsaeed.tech/)
[![Tests: 3,769](https://img.shields.io/badge/tests-3%2C769-2F7550?style=flat-square&labelColor=041E13)](#run-the-tests)
[![Python 3.15](https://img.shields.io/badge/python-3.15-2F7550?style=flat-square&labelColor=041E13&logo=python&logoColor=9FDDB8)](#install)
[![Licence: MIT](https://img.shields.io/badge/licence-MIT-2F7550?style=flat-square&labelColor=041E13)](LICENSE)
[![Paper: arXiv 2111.07380](https://img.shields.io/badge/paper-arXiv%3A2111.07380-2F7550?style=flat-square&labelColor=041E13)](https://arxiv.org/abs/2111.07380)

A pairwise-masking secure aggregation protocol built from standard cryptographic primitives, a published attack against it, and two defences.

## What it is

Secure aggregation lets a server learn the **sum** of the private updates of several clients without learning any single update. Each pair of clients agrees on a secret and expands it into a random mask. One adds the mask, the other subtracts it, and the masks cancel only in the sum.

A malicious server can defeat this by sending different models to different clients, so that all but one client contribute zero (Pasquini, Francati and Ateniese, "Eluding Secure Aggregation in Federated Learning via Model Inconsistency", ACM CCS 2022, [arXiv:2111.07380](https://arxiv.org/abs/2111.07380)). This project:

1. builds the masking protocol from standard primitives, for one server and 3 to 7 clients (five by default);
2. reproduces that attack against it;
3. adds and tests two defences described in the same paper.

It is a hybrid cryptographic application:

| Family | Mechanism | Job |
|---|---|---|
| Asymmetric | Diffie-Hellman, 3072-bit group 15 of RFC 3526 | A shared secret for each pair of clients |
| Asymmetric | RSA-3072 signatures with PSS | Authenticates key-agreement values and fingerprints |
| Symmetric | AES-256 in CTR mode | The keystream used as the mask that hides each update |
| Symmetric | AES-256-GCM with PBKDF2 | Encrypts each stored private key |
| Symmetric | AES-256-GCM | With dropout recovery: encrypts the secret shares on their way |
| Hash | SHA-256, HKDF | Fingerprint of the round message; derivation of the AES keys |
| Secret sharing | Shamir, 3 of 5 (t of n in general) | With dropout recovery: any t clients can help to remove the masks of a missing one |

**The [documentation](https://secagg.khaledsaeed.tech/docs.html)** explains all of this from the beginning: federated learning, the mathematics and every algorithm with small numbers, the protocol message by message, the attacks, the defences, the tests and the limits. It needs no knowledge of cryptography or machine learning.

The full design, with every byte layout and the reason for each parameter, is in [docs/design-spec.md](docs/design-spec.md). The security argument (what is protected, under which assumptions, and what is not) is in [docs/security.md](docs/security.md).

## One round, message by message

An honest round: every client gets the same round message, compares signed fingerprints, and uploads its masked update.

![The eight steps of an honest round](docs/figures/honest-round.svg)

An attacked round with defence B: the server sends different round messages, the fingerprints disagree, and nobody uploads.

![An attacked round that the clients abort](docs/figures/attack-defence-b.svg)

`scripts/show_round.py --scenario NAME` prints this flow for any scenario, and `--svg FILE` draws it. It runs one round in one process with keys made in memory, so it needs no setup.

## What it does not protect against

The defences mitigate model inconsistency only. The authors of the paper call them heuristic and say they do not stop all attacks; this project claims the same. The system does not protect against a server that sends the same malicious model to every client (the scenario `same-model` shows this), returns a false sum, or stops the protocol, or against what the sum itself reveals. A round stops if any client is missing, unless dropout recovery is switched on.

All clients are assumed to be honest. With dropout recovery on, one client that works with the server is enough to expose a single update with five or seven clients, and two with four or six ([security properties](docs/security.md), C1).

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

## Set up the keys

Each client has an RSA signing key, stored in a password-encrypted key file. Create the key files and the list of public keys once, for five clients unless you choose another number (see [Three to seven clients](#three-to-seven-clients)):

```bash
.venv/bin/python scripts/setup_keys.py
```

It asks for a password for each client (at least 8 characters). With `--same-password` it asks once. The files are written to `~/.secagg/`, outside the repository; `--home DIR` or the environment variable `SECAGG_HOME` chooses another place.

## Run the demonstration

```bash
.venv/bin/python scripts/run_demo.py
```

It asks for the passwords, then runs each scenario with one server process and one process for each client on a free local port, and prints what happened:

| Scenario | What it shows |
|---|---|
| `honest` | The server learns the exact sum of all the updates and nothing else |
| `attack` | The server sends a rigged model to every client but one. The sum is now the update of that one alone, and the server rebuilds its image from it |
| `attack-defence-a` | Masks are bound to the round message. They no longer cancel, so the sum is useless to the server |
| `attack-defence-b` | Clients compare signed fingerprints first. They disagree, and nobody uploads |
| `lr-attack` | A second form of the attack that changes only the learning rate |

`--scenario NAME` runs chosen scenarios (also `attack-both`, `lr-attack-defence-a`, `lr-attack-defence-b`), and `--target N` picks the attacked client. The script exits with status 0 only if every scenario gave the result the design expects.

The parties can also be started by hand, one terminal for the server and one for each client:

```bash
.venv/bin/python scripts/run_server.py --port 9000
```

```bash
.venv/bin/python scripts/run_client.py --id 1 --port 9000
```

Add `--attack suppression --target 1` to the server for an attacked round, and `--no-defence-a` or `--no-defence-b` to the clients to switch a defence off (with `--no-defence-b` on the clients, start the server with `--no-fingerprints`).

## The web site and its simulation

**[secagg.khaledsaeed.tech](https://secagg.khaledsaeed.tech/)** explains the project, has a simulation of all 19 scenarios, and holds the [documentation](https://secagg.khaledsaeed.tech/docs.html). The simulation shows recordings of real rounds, made with the code of this repository. The same site runs on your own computer, where every round is new. Build its pages once, with [Node.js](https://nodejs.org) 22.23.4 or later:

```bash
npm --prefix web ci
```

```bash
npm --prefix web run build
```

Then start it, which needs Python only:

```bash
.venv/bin/python scripts/run_web.py --open
```

![The page after an attack against defence A: the masks of client 3 do not cancel, and the server reads noise](docs/figures/web-page.jpg)

The simulation shows any scenario step by step, with one training step per client: the messages, what each client uploads, whether the pair masks cancel, and what the server can read from the sum. Everything on it comes from a real round, which runs in one process with keys made in memory. So it needs no key files and no password. `run_web.py` serves the site on 127.0.0.1 only, needs no Python library beyond those above, and loads nothing from the internet. Ctrl-C stops it, and `--port N` chooses another port than 8000.

The arrow keys move one step, the space bar plays and pauses, and End jumps to the result. Pointing at a client shows its four masks, and pressing it (Enter, a click or a tap) keeps them in front. `scripts/build_site.py DIRECTORY` records all rounds and writes the site with the built pages as plain files. A workflow does this for every push and publishes the result.

The pages are an [Astro](https://astro.build) project in `web/`, and the documentation uses its theme [Starlight](https://starlight.astro.build). Its pages are Markdown files in `web/src/content/docs/docs/`. The reference pages are made from the files in `docs/` at every build.

The icons are from [Lucide](https://lucide.dev) (ISC licence) and the GitHub mark is from [Octicons](https://github.com/primer/octicons) (MIT); both texts are in `web/public/icons-license.txt`. The typeface is [Familjen Grotesk](https://github.com/Familjen-Sthlm/Familjen-Grotesk) (SIL Open Font License, `web/public/familjen-grotesk-license.txt`). The formulas are drawn with [KaTeX](https://katex.org) (MIT, its fonts under the SIL Open Font License, `web/public/katex-license.txt`).

## Evidence against the server

Defence B stops the attack, but a client that sees a different fingerprint cannot prove who caused it. With signing switched on, the server signs every round message, and a client that catches two different ones keeps a record that anyone can check with public keys alone.

```bash
.venv/bin/python scripts/setup_keys.py --server-key --overwrite
```

This makes a new set-up with a key for the server. `--overwrite` is needed only if keys exist already, and it replaces all of them. For another number of clients than five, add `--clients N` here too.

```bash
.venv/bin/python scripts/run_demo.py --scenario honest-signed attack-evidence
```

In the attacked round nobody uploads, and each client writes a record of 1,654 bytes, whatever the number of clients. By hand, `run_server.py --signed` and `run_client.py --signed --evidence DIR` do the same, and this checks a record:

```bash
.venv/bin/python scripts/verify_evidence.py DIR/evidence-client1-round0.bin
```

The record is best effort: a server that withholds the fingerprints is still stopped, but leaves no proof. The design explains the limits.

## Finish a round without missing clients

Normally one missing client ends the round, because its masks stay in the sum. With dropout recovery on, every client shares its round secrets among all clients (Shamir's scheme: any three of five, in general any t of n), encrypted for each receiver. If up to two of five clients disappear after the fingerprint step (one of four, three of seven), the others help the server to remove exactly their masks, and the server gets the exact sum of the updates that arrived. It follows Bonawitz et al., "Practical Secure Aggregation for Privacy-Preserving Machine Learning", ACM CCS 2017.

```bash
.venv/bin/python scripts/run_demo.py --scenario recovery recovery-one-missing recovery-two-missing recovery-three-missing recovery-lost-after-upload
```

| Scenario | What it shows |
|---|---|
| `recovery` | Nobody is missing: the exact sum of all |
| `recovery-one-missing`, `recovery-two-missing` | The exact sum of the others |
| `recovery-three-missing` | Too many are missing: the round is aborted and there is no sum |
| `recovery-lost-after-upload` | A client that uploads and then disappears stays in the sum |
| `recovery-attack-defence-a`, `recovery-attack-defence-b` | The attack fails as it does without recovery |
| `recovery-difference` | **A limit:** the server repeats a model, leaves one client out of the second round, and subtracts the two sums |

By hand, start the server and all clients with `--recovery`. `--crash before-upload` or `--crash after-upload` makes a client stop in the middle of the round.

Recovery is off by default because of that limit. The server decides who counts as missing, so over two rounds with the same model it can learn the update of a single client, with both defences on. Recovery also adds about 13 kB per client to every round with five clients (10 kB with four, 18 kB with seven). It needs at least four clients.

## Train over several rounds

```bash
.venv/bin/python scripts/run_training.py --rounds 20
```

It runs the server and the clients of the roster for 20 honest rounds with both defences on, and compares the result with federated averaging that uses no protection at all. In every round the two agree up to the rounding of the fixed-point encoding, at most 3 × 10^-8 per weight, and the script checks this. After 20 rounds the two models agree to about seven decimal places. `--plot FILE` also draws the two loss curves.

Each client can do several training steps on its image before it uploads, up to 10:

```bash
.venv/bin/python scripts/run_training.py --rounds 20 --local-steps 5
```

The server chooses the number and sends it in the round message, and a client refuses more than 10. `run_demo.py` and `run_server.py` have the same option. The attack works with any number of steps, and so does each defence. The number is part of the fingerprint, because a server that gives clients different numbers can isolate one of them with this difference alone. More steps make the models of the two trainings drift apart a little faster over many rounds (6 × 10^-6 after 20 rounds with 10 steps). A high learning rate can push values above the limit of the encoding, 16. They are then clipped, and the script reports the round as different.

## A limit of both defences: the same model for everyone

Both defences compare what the clients received. A server that sends every client the same rigged model leaves nothing to compare, and the scenario `same-model` shows what it can still do:

```bash
.venv/bin/python scripts/run_demo.py --scenario same-model --target 2
```

The rigged model sorts the clients into bins by one number computed from their image, a random projection. In the correct sum, the difference of two neighbouring rows of the first layer then holds only the clients of one bin, and a client that is alone in its bin gives away its image exactly, and with it its label and its whole update. With five clients and the published seed, clients 3 and 5 share a bin, so the server rebuilds the images of clients 1, 2 and 4; with seven clients five of them. Every client uploads, the sum is the true sum, and no evidence is written. The script prints `limit shown`. The idea is the "imprint" layer of Fowl et al., *Robbing the Fed* (ICLR 2022), applied to a sum over clients. Details: [design section 12d](docs/design-spec.md).

## Three to seven clients

Five clients is the default. `setup_keys.py --clients N` makes a set-up for 3 to 7 clients, and every other script takes the number from the list of public keys that it writes, `roster.json`. Nothing that the server sends can change it: a client compares every list and the round message with its own roster, and aborts if the number differs.

```bash
.venv/bin/python scripts/setup_keys.py --clients 7 --overwrite
```

`--overwrite` replaces an existing set-up and deletes the key files of clients above the new number; without it, the script refuses before it asks for a password. Every script that reads the roster prints the number it found. By hand, start the server with `--clients N`; it waits for that many clients and turns away any other one.

| Clients | Threshold `t` of recovery | Clients that may be missing with recovery |
|---|---|---|
| 3 | 3 | none, so recovery is refused |
| 4 | 3 | 1 |
| 5 | 3 | 2 |
| 6 | 4 | 2 |
| 7 | 4 | 3 |

Eight clients could reach a sum of exactly 2^31, which would decode wrongly. With two, each update would follow from the sum and the other one. The scenarios with a fixed number of missing clients run only where their title is true: `recovery-two-missing` with 5 to 7 clients, `recovery-three-missing` with 4 to 6. With five clients every message is byte for byte the same as before the number could be chosen; a test compares them with recorded hashes.

**A limit:** two honest runs with different numbers of clients, the same model and the same samples differ by the updates of the extra clients. Runs with 5 and 4 clients give the update of client 5, and in this demonstration the model and the samples are always the same. The guarantee of the design holds for one round. The web site always shows five clients.

## Layout

```
src/secagg/    the protocol code
tests/         3,769 tests, about one file per module, plus fuzz, hostile-peer and property suites
web/           the pages of the web site and the documentation (Astro)
scripts/       key setup, the server, the client, the demonstration, training,
               the evidence check, the round view, the web site
docs/          the protocol design, the security properties, the module interfaces,
               and the logo and colours (docs/brand/)
```

## Keys and secrets

Private keys are generated on the machine at setup and stored only in password-encrypted key files, in a directory outside this repository. No key, key file or password is ever committed.

## Contributing

Corrections, tests and questions are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) explains the set-up and the rules, and the [code of conduct](CODE_OF_CONDUCT.md) applies to everyone. To report a weakness, read the [security policy](SECURITY.md) first. [ACCESSIBILITY.md](ACCESSIBILITY.md) says what works on the web site, what does not yet, and how to report a barrier.

## Licence

[MIT](LICENSE). The icons, the typeface and the formula fonts keep their own licences, which are in `web/public/`.
