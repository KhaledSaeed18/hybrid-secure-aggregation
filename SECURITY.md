# Security policy

This is a demonstration of a protocol, an attack and two defences. **Do not use it to protect real data.**

Only the current `main` branch is maintained.

## Report a weakness

Please do not put the details of an unfixed weakness in a public issue. Use the [private report form](https://github.com/KhaledSaeed18/hybrid-secure-aggregation/security/advisories/new) instead. Only the maintainer can read it, and you need a GitHub account.

A useful report names the commit, the scenario or the command, what an attacker controls, and what the attacker learns or changes. A failing test is the best form.

## What counts

- A server that learns more than the exact sum in a case that [docs/security.md](docs/security.md) says is protected.
- A forged or replayed message, signature, fingerprint or evidence record that is accepted.
- A private key, password or mask that is written to a file, a log or an error message in the clear.
- A message from another party that crashes a process or makes it hang.
- A client that takes part in a round of another number of clients than its own list of public keys names.

## What is already known

These are stated limits, not new findings. The reasons are in [docs/security.md](docs/security.md).

- The defences address model inconsistency only. A server that sends the same malicious model to everyone, returns a false sum or stops the round is not prevented. The scenario `same-model` shows the first case: with both defences on, the server rebuilds the images, labels and updates of some clients from a correct sum.
- Clients are assumed to be honest. With dropout recovery on, one client that works with the server is enough to expose a single update with five or seven clients, and two with four or six.
- The sum itself can reveal something about the updates.
- With dropout recovery on, a server can learn one update from two rounds with the same model.
- Two honest runs with different numbers of clients, the same model and the same samples, differ by the updates of the extra clients. The guarantee covers one round.
