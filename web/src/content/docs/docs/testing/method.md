---
title: "How it was tested"
description: "Tests written from the design, faults planted on purpose, and the trap of a test that passes for the wrong reason."
---

## Tests from the design, not from the code

A test written by the author of the code tends to repeat the author's misunderstandings. So the two were separated. The tests of the basic protocol were written from the design documents *without reading the code*, and the code was written from the same documents. When the two disagreed, the document decided. After that, an independent review examined the code.

For the later parts this is only partly true, and it should be said:

- The recovery extension has both kinds: 196 tests were written from the documents alone, the others together with the code.
- The random tests, and the 404 tests of the web site and of several training steps, were written with knowledge of the code. So were the 776 tests of three to seven clients. For these, the expected results were taken from the design before the code was changed.

## The order of a repair

A finding was handled in a fixed order. If it showed a gap in the design, the rule was written into the design document first. Then the code was changed. Then tests for the rule were added.

## A negative test must fail for the reason it names

Suppose a test sends a public value of 0 with an invalid signature. The client rejects it. Good? Perhaps only because of the signature, and the missing range check goes unnoticed.

Here a bad value is therefore wrapped in a message that is *otherwise valid*, with a valid signature. Only the check under test can then reject it.

## Planting faults

How do you know that tests would notice a mistake? Make one. Reviewers changed the code on purpose, for example by removing a check, and counted how many changes the tests noticed.

| Part | Faults planted | Noticed at first | What followed |
|---|---|---|---|
| Foundation modules, first review | 36 | 11 | 35 tests were added |
| Recovery | 18 | all but one | One test was made stricter; then all |
| Web site | 28 | 27 | One assertion was added |
| Several training steps | 13 | 13 | A review found two more that were missed; tests for both |
| Three to seven clients | 18 | 17 | A test for a client that divided the sum by five instead of $n$ |
| The same, second review | 18 | 15 | One real gap: a server that continued with three answers where four are needed. The other two changed nothing that matters |
| Same model for everyone | 28 | 22 | Tests for four of the six |

The first line is the most instructive. The tests looked complete, and they missed 25 of 36 faults.

Of the last six, two are left: a tolerance that changes nothing with these data, and the scripts of the web page, which have no automated tests.
