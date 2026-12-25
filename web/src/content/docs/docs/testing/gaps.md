---
title: "What was not tested"
description: "Where the evidence ends."
---

The tests do not prove that the system is secure, and the reviews had gaps.

- **Review by reading.** The basic modules (keys, signatures, masks, encoding, message formats) had a hands-on review with deliberate code changes. The client, the server, the round logic and the socket code had a review by reading only.
- **Unknown sensitivity.** For the client, the server and the socket code outside recovery, only single faults were planted. So we do not know how many errors their tests would miss.
- **One machine.** All tests ran over the loopback interface. A real network, with delays and packet loss, was not examined.
- **Random tests cover many inputs, but not all.** A passing fuzz test does not prove the absence of a fault.
- **Time.** Timing side channels were not measured.
- **The page scripts** of the web site have no automated tests.

What follows from these gaps is part of the [security analysis](/docs/security/limits.html).
