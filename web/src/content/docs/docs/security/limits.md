---
title: "Assumptions, risks and limits"
description: "Everything the system does not protect against, in one place."
---

A security claim is only as useful as the list of things it leaves out. This is that list.

## Assumptions

If one of these fails, the related property may fail too.

- **Honest clients.** If all $n - 1$ other clients gave the server the masks they share with the target, the target's update would be exposed. With recovery on, far fewer are enough: $2t - n$, which is **one** of five or seven clients and **two** of four or six. A dishonest client can sign two different survivor lists, and the server can then collect both secrets of the target. The original protocol ([Bonawitz et al., 2017](/docs/project/references.html#bonawitz2017)) tolerates some dishonest clients with a higher threshold, which is not claimed here.
- **A correct roster.** The list of public keys reaches every client over a path that the server does not control. Here the setup script writes it. In a real deployment, certificates or another key infrastructure would do this.
- **Secure randomness.** Keys, salts and nonces are only as good as the random generator of the operating system.
- **Hard problems.** Diffie-Hellman in group 15 and forging RSA signatures are infeasible, SHA-256 is collision resistant, and AES behaves like a random permutation. A large quantum computer would break the first two.
- **A correct library.** We rely on the `cryptography` library and the code beneath it. We chose the parameters, but did not audit the library.
- **An intact client machine.** Malicious software on a client could read the picture directly, and no protocol prevents that.

## Known ways to an update

These are the serious ones, because they work with both defences on.

1. **[The same malicious model for everyone](/docs/attack/same-model.html).** Three of five pictures with the published seed, and on average 3.9 of five over 200 seeds.
2. **[The difference of two rounds](/docs/extensions/recovery-limit.html),** only with recovery on. The most serious risk that we know of in the system, and the reason why recovery is off by default.
3. **[Two runs with different numbers of clients](/docs/protocol/clients.html#a-limit-across-runs).**

## Residual risks

- **Denial of service.** The server can stop any round by sending nothing or one wrong byte. Defence B even makes this easy. We accept it: a stopped round reveals no update.
- **Information in the sum.** The sum is revealed by design. With five clients, each contributes a fifth of the average, so the sum may say much about one of them. Someone who knows all the other updates can subtract them. Larger groups reduce the effect and do not remove it.
- **Side channels.** We searched the code for comparisons whose duration could reveal a secret, and found none: every comparison of byte strings in our code concerns public data. Secret checks happen inside the library. We did not measure any timing. The arithmetic of the secret sharing uses Python integers, which are not designed for constant time. The server cannot learn from *whether* a client aborts, but *when* a client answers was not studied.
- **Secrets in memory.** Python offers no reliable way to overwrite keys and passwords. An attacker who can read the memory of a client process could find them.
- **Weak passwords.** PBKDF2 slows down guessing and does not prevent it.
- **Restarted clients.** The round counter is not stored on disk. Fresh keys cover this case, but a stored counter would be a second barrier.
- **Finite-field Diffie-Hellman.** A product should use elliptic curves. The library has marked the variant as deprecated, and pinning the version means that security updates must be adopted by hand. The full test that a public value lies in the large subgroup is left out, which is safe only with honest clients.

## Limitations of the project

- **At most seven clients.** More would need a larger modulus or a smaller clip.
- **Limited handling of lost clients.** By default one missing client ends the round.
- **Minimal training.** Each client trains on one picture, with at most ten steps in a round. This is the clearest case for the attack. With more samples, the attack would still isolate the target's update, but the simple reconstruction would not apply directly.
- **Built-in pictures,** drawn by our own code, and not a public data set such as MNIST ([LeCun et al., 1998](/docs/project/references.html#lecun1998)). The results say nothing about accuracy on real data.
- **One machine.** Every process could read the same disk. The separation is a convention here.
- **No integrity of the result.** The server can return a false sum, and the clients cannot detect it.
- **Best-effort evidence.** A server that withholds the fingerprint list leaves no record.
- **Incomplete review,** as [stated with the tests](/docs/testing/gaps.html).

## What is not claimed

The two defences are proposals of Pasquini et al. ([Pasquini et al., 2022](/docs/project/references.html#pasquini2022)), who call them heuristic and say that they do not stop all attacks. The project implements them with one change, a fingerprint in the key derivation, and shows that they stop three forms of one attack. **This is not a proof of security, and 3,777 passing tests are not one either.** Recovery follows a published protocol, but parameters and message formats were changed, and no proof is claimed for this version.

We do not claim to be the first to implement these defences. And the program is not ready for real data. It makes an attack, its cause and two countermeasures visible and testable.

## What remains

Within these limits, the result is clear. In every scenario of the model-inconsistency attack that was tested, the target's update was revealed exactly when both defences were off, and neither defence alone let it through.
