---
title: "What the project taught us"
description: "Five lessons that hold beyond this protocol."
---

**Correct primitives do not make a correct protocol.** The attack succeeds against flawless AES, RSA and Diffie-Hellman. The primitives were not broken; the protocol around them was. What a signature or a key is *bound to* matters as much as the algorithm.

**Bind everything, not only the obvious part.** A defence that covered only the model weights would be bypassed by [changing the learning rate](/docs/attack/variants.html). The fingerprint therefore covers every byte of the round message.

**Small details decide.** Converting a negative number directly to an unsigned integer silently gives zero. A check that accepts five copies of a client's own fingerprint checks nothing. Both [faults](/docs/testing/defects.html) were found in review and not by luck. This is the argument for reviewing a design before writing code, and for writing tests from the design and not from the code.

**A new feature can weaken an old guarantee.** Recovery is secure within one round, and still it opened [a leak across rounds](/docs/extensions/recovery-limit.html) that did not exist before. It was found by asking what the server can do with *two correct results*, and not by looking for a faulty step. A free choice of the number of clients opened the same kind of leak.

**State the limits, and build them.** The defences do not stop a server that sends the same malicious model to everyone. That sentence was in the design from the beginning. [Building the attack](/docs/attack/same-model.html) made it concrete: the round looked honest in every respect that a client can check.
