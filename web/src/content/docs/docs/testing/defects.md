---
title: "Defects found and fixed"
description: "The real mistakes of the project, how each was found, and what it teaches."
---

A project that reports no mistakes has not looked. These are the most instructive ones.

## In the design

**Defence B could be bypassed on paper.** The first draft did not tie a fingerprint to its position in the list, and did not forbid a second round message. Both attacks would have worked. A review found this before any code existed. The design received the position rule and the [strict state table](/docs/protocol/rules.html).

**An abort could reveal one bit.** A later review asked whether a server could choose weights that overflow for some pictures only. It could, and would then have learned something from who aborts. Weights are now limited to $10^6$ and pixels to the range 0 to 1.

**Recovery had a limit that nobody had stated.** An independent review of the recovery design found that a server can [subtract the sums of two rounds](/docs/extensions/recovery-limit.html). This cannot be repaired within the design. It is now stated as the main limit, shown by a scenario, and the reason why recovery is off by default. The same review found that the time limits of client and server could expire together, that a slow client could block the next round, and that a rebuilt value with a leading zero byte would give a wrong key.

## In the code

**Negative numbers became zero.** A direct conversion of negative numbers to unsigned integers [gives 0](/docs/protocol/encoding.html#the-trap). The masks would still have cancelled, and the protocol would have seemed to work.

**A wrong length was accepted.** The independent tests showed that the encoding function accepted an update of the wrong length. It now checks the exact shape.

**A client could hold up a round.** The server restarted its time limit after every message, also after one that it ignored. A client that kept sending messages of an old round could keep a round open without end. There is now one deadline for each step, which no message restarts.

**An error could carry the password.** The first code review found that an error object could contain the password, that a key file could be damaged by an interrupted write, and that a client could not wait for a round without a time limit.

## In the tests and tools

**Tests missed deliberate errors.** The first code review planted 36 faults. The tests failed to notice 25 of them.

**A test passed for the wrong reason.** Running the demonstration by hand showed that a repeated `--scenario` option kept only the last name. The test had searched for words that also appeared elsewhere in the output.

**An honest server looked guilty.** In a signed honest round, the round view first reported that the clients had received different messages. [PSS](/docs/crypto/rsa-pss.html) is randomised, so five signatures on one message are five different byte strings. The tool now compares the messages without their signatures.

**True is 1.** An identifier given as `True` or `1.0` passed some checks, because Python treats both as equal to 1. The type is now checked as well.

## What they have in common

Hardly any of these is a mistake in cryptography. They are mistakes at the seams: between a signature and its meaning, a number and its bytes, a check and its position. Many were found by reading with a hostile eye, and not by running the program.
