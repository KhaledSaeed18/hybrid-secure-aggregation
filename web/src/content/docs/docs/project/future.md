---
title: "What could come next"
description: "Improvements that would remove a limit, and one attack that was tried and not built."
---

- **Recovery without the leak across rounds.** Fresh training data in every round, or noise that the clients add to their updates, would remove or reduce [the leak](/docs/extensions/recovery-limit.html). Recovery could then be on by default.
- **Elliptic curves.** Curve-based key agreement and signatures give the same strength with far smaller keys and less computation.
- **Many more clients and real data.** Real groups have hundreds or thousands of clients. That needs a larger modulus for the sum, and other ways to share keys, because the number of pairs grows with the square of the number of clients.
- **Integrity of the result.** A client cannot check that the sum returned by the server is correct. *Verifiable aggregation* would close this.
- **A defence against the same model for everyone.** Checks on the model, noise, or more samples per client would reduce what [that attack](/docs/attack/same-model.html) reveals.
- **A hands-on adversarial review** of the round, server and network code, of the kind already carried out for the foundation modules.

## The attack that was not built

The paper of Pasquini et al. ([Pasquini et al., 2022](/docs/project/references.html#pasquini2022)) has a second attack, the *canary gradient*. One hidden unit is trained to fire only for a picture that the server chooses, and is switched off for every other client. A non-zero value at that unit in the sum tells the server that its target trained on this picture: a single bit of knowledge.

We tried it in a prototype that is not part of the code, and the mechanism works in this network: in all 500,000 cases that we measured, the server's answer was right. We did not build it, because here it would not be the paper's attack. With one hidden layer the unit sees the raw picture. So when it fires, the sum gives the server the target's picture and label, as the suppression attack does, and not the single bit of the paper.

A faithful version needs a deeper network with a normalization layer, which is another model. Both defences would stop its targeted form, because it sends different models to different clients.
