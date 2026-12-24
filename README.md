[![secagg: a server that can add, but not read](docs/brand/banner.jpg)](https://secagg.khaledsaeed.tech/)

# Hybrid Secure Aggregation for Federated Learning with a Guard Against Model Inconsistency

[![Web site](https://img.shields.io/website?url=https%3A%2F%2Fsecagg.khaledsaeed.tech&label=web%20site&up_message=online&down_message=offline&style=flat-square&labelColor=041E13&up_color=2F7550)](https://secagg.khaledsaeed.tech/)
[![Tests: 2,869](https://img.shields.io/badge/tests-2%2C869-2F7550?style=flat-square&labelColor=041E13)](#run-the-tests)
[![Python 3.15](https://img.shields.io/badge/python-3.15-2F7550?style=flat-square&labelColor=041E13&logo=python&logoColor=9FDDB8)](#install)
[![Licence: MIT](https://img.shields.io/badge/licence-MIT-2F7550?style=flat-square&labelColor=041E13)](LICENSE)
[![Paper: arXiv 2111.07380](https://img.shields.io/badge/paper-arXiv%3A2111.07380-2F7550?style=flat-square&labelColor=041E13)](https://arxiv.org/abs/2111.07380)

A pairwise-masking secure aggregation protocol built from standard cryptographic primitives, a published attack against it, and two defences.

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
| Symmetric | AES-256-GCM | With dropout recovery: encrypts the secret shares on their way |
| Hash | SHA-256, HKDF | Fingerprint of the round message; derivation of the AES keys |
| Secret sharing | Shamir, 3 of 5 | With dropout recovery: any three clients can help to remove the masks of a missing one |

The full design, with every byte layout and the reason for each parameter, is in [docs/design-spec.md](docs/design-spec.md). The security argument (what is protected, under which assumptions, and what is not) is in [docs/security.md](docs/security.md).

## One round, message by message

An honest round: every client gets the same round message, compares signed fingerprints, and uploads its masked update.

![The eight steps of an honest round](docs/figures/honest-round.svg)

An attacked round with defence B: the server sends different round messages, the fingerprints disagree, and nobody uploads.

![An attacked round that the clients abort](docs/figures/attack-defence-b.svg)

`scripts/show_round.py --scenario NAME` prints this flow for any scenario, and `--svg FILE` draws it. It runs one round in one process with keys made in memory, so it needs no setup.

## What it does not protect against

The defences mitigate model inconsistency only. The authors of the paper call them heuristic and say they do not stop all attacks; this project claims the same. The system does not protect against a server that sends the same malicious model to every client, returns a false sum, or stops the protocol, or against what the sum itself reveals. A round stops if any client is missing, unless dropout recovery is switched on.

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

Each client has an RSA signing key, stored in a password-encrypted key file. Create the five key files and the list of public keys once:

```bash
.venv/bin/python scripts/setup_keys.py
```

It asks for a password for each client (at least 8 characters). With `--same-password` it asks once. The files are written to `~/.secagg/`, outside the repository; `--home DIR` or the environment variable `SECAGG_HOME` chooses another place.

## Run the demonstration

```bash
.venv/bin/python scripts/run_demo.py
```

It asks for the passwords, then runs each scenario with one server process and five client processes on a free local port, and prints what happened:

| Scenario | What it shows |
|---|---|
| `honest` | The server learns the exact sum of the five updates and nothing else |
| `attack` | The server sends a rigged model to four clients. The sum is now the update of the fifth alone, and the server rebuilds that client's image from it |
| `attack-defence-a` | Masks are bound to the round message. They no longer cancel, so the sum is useless to the server |
| `attack-defence-b` | Clients compare signed fingerprints first. They disagree, and nobody uploads |
| `lr-attack` | A second form of the attack that changes only the learning rate |

`--scenario NAME` runs chosen scenarios (also `attack-both`, `lr-attack-defence-a`, `lr-attack-defence-b`), and `--target N` picks the attacked client. The script exits with status 0 only if every scenario gave the result the design expects.

The parties can also be started by hand, in six terminals:

```bash
.venv/bin/python scripts/run_server.py --port 9000
```

```bash
.venv/bin/python scripts/run_client.py --id 1 --port 9000
```

Add `--attack suppression --target 1` to the server for an attacked round, and `--no-defence-a` or `--no-defence-b` to the clients to switch a defence off (with `--no-defence-b` on the clients, start the server with `--no-fingerprints`).

## The web site and its simulation

**[secagg.khaledsaeed.tech](https://secagg.khaledsaeed.tech/)** explains the project and has a simulation of all 18 scenarios. It shows recordings of real rounds, made with the code of this repository. This starts the same site on your own computer, where every round is new:

```bash
.venv/bin/python scripts/run_web.py --open
```

![The page after an attack against defence A: the masks of client 3 do not cancel, and the server reads noise](docs/figures/web-page.jpg)

The simulation shows any scenario step by step, with one training step per client: the messages, what each client uploads, whether the pair masks cancel, and what the server can read from the sum. Everything on it comes from a real round, which runs in one process with keys made in memory. So it needs no key files and no password. `run_web.py` serves the site on 127.0.0.1 only, uses no library beyond those above, and loads nothing from the internet. Ctrl-C stops it, and `--port N` chooses another port than 8000.

The arrow keys move one step, the space bar plays and pauses, and End jumps to the result. Pointing at a client shows its four masks, and pressing it (Enter, a click or a tap) keeps them in front. `scripts/build_site.py DIRECTORY` records all rounds and writes the site as plain files. A workflow does this for every push and publishes the result.

The icons are from [Lucide](https://lucide.dev) (ISC licence) and the GitHub mark is from [Octicons](https://github.com/primer/octicons) (MIT); both texts are in `src/secagg/page/icons-license.txt`. The typeface is [Familjen Grotesk](https://github.com/Familjen-Sthlm/Familjen-Grotesk) (SIL Open Font License, `src/secagg/page/familjen-grotesk-license.txt`).

## Evidence against the server

Defence B stops the attack, but a client that sees a different fingerprint cannot prove who caused it. With signing switched on, the server signs every round message, and a client that catches two different ones keeps a record that anyone can check with public keys alone.

```bash
.venv/bin/python scripts/setup_keys.py --server-key
```

```bash
.venv/bin/python scripts/run_demo.py --scenario honest-signed attack-evidence
```

In the attacked round nobody uploads, and each of the five clients writes a record of 1,654 bytes. By hand, `run_server.py --signed` and `run_client.py --signed --evidence DIR` do the same, and this checks a record:

```bash
.venv/bin/python scripts/verify_evidence.py DIR/evidence-client1-round0.bin
```

The record is best effort: a server that withholds the fingerprints is still stopped, but leaves no proof. The design explains the limits.

## Finish a round without missing clients

Normally one missing client ends the round, because its masks stay in the sum. With dropout recovery on, every client shares its round secrets among all clients (Shamir's scheme, any three of five), encrypted for each receiver. If up to two clients disappear after the fingerprint step, the others help the server to remove exactly their masks, and the server gets the exact sum of the updates that arrived. It follows Bonawitz et al., "Practical Secure Aggregation for Privacy-Preserving Machine Learning", ACM CCS 2017.

```bash
.venv/bin/python scripts/run_demo.py --scenario recovery recovery-one-missing recovery-two-missing recovery-three-missing recovery-lost-after-upload
```

| Scenario | What it shows |
|---|---|
| `recovery` | Nobody is missing: the exact sum of five |
| `recovery-one-missing`, `recovery-two-missing` | The exact sum of the other four, or three |
| `recovery-three-missing` | Too many are missing: the round is aborted and there is no sum |
| `recovery-lost-after-upload` | A client that uploads and then disappears stays in the sum |
| `recovery-attack-defence-a`, `recovery-attack-defence-b` | The attack fails as it does without recovery |
| `recovery-difference` | **A limit:** the server repeats a model, leaves one client out of the second round, and subtracts the two sums |

By hand, start the server and all clients with `--recovery`. `--crash before-upload` or `--crash after-upload` makes a client stop in the middle of the round.

Recovery is off by default because of that limit. The server decides who counts as missing, so over two rounds with the same model it can learn the update of a single client, with both defences on. Recovery also adds about 13 kB per client to every round.

## Train over several rounds

```bash
.venv/bin/python scripts/run_training.py --rounds 20
```

It runs the server and the five clients for 20 honest rounds with both defences on, and compares the result with federated averaging that uses no protection at all. In every round the two agree up to the rounding of the fixed-point encoding, at most 3 × 10^-8 per weight, and the script checks this. After 20 rounds the two models agree to about seven decimal places. `--plot FILE` also draws the two loss curves.

Each client can do several training steps on its image before it uploads, up to 10:

```bash
.venv/bin/python scripts/run_training.py --rounds 20 --local-steps 5
```

The server chooses the number and sends it in the round message, and a client refuses more than 10. `run_demo.py` and `run_server.py` have the same option. The attack works with any number of steps, and so does each defence. The number is part of the fingerprint, because a server that gives clients different numbers can isolate one of them with this difference alone. More steps make the models of the two trainings drift apart a little faster over many rounds (6 × 10^-6 after 20 rounds with 10 steps). A high learning rate can push values above the limit of the encoding, 16. They are then clipped, and the script reports the round as different.

## Layout

```
src/secagg/    the protocol code
tests/         2,869 tests, about one file per module, plus fuzz, hostile-peer and property suites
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

[MIT](LICENSE). The icons and the typeface keep their own licences, which are stored next to them.
