---
title: "Performance"
description: "What each step costs, measured on a laptop."
---

The timings were measured on a recent laptop with other programs running. The upper part shows medians of repeated calls, the lower part complete runs.

| Operation | Time |
|---|---|
| RSA-3072 signature / verification | 1.8 ms / 0.06 ms |
| Diffie-Hellman key generation / shared secret | 0.7 ms / 0.7 ms |
| One mask vector of 25,450 numbers | 0.03 ms |
| File key from a password (600,000 iterations) | 85 ms |
| Key setup for five clients | 0.4 to 0.6 s |
| One scenario with six processes | 1.3 to 1.6 s |
| Five default scenarios in one run | 5.3 to 5.4 s |
| Training, 1 round / 20 rounds | 1.3 s / 1.8 to 1.9 s |
| One round in one process, without / with recovery | 21.5 ms / 44.9 ms |
| The same with one / two clients missing | 67.8 ms / 80.9 ms |
| One recovery scenario with six processes | 1.3 to 1.6 s |
| One round in one process, 3 / 5 / 7 clients | 11 ms / 22 ms / 37 ms |
| The same with recovery and $n - t$ missing, 4 / 5 / 7 clients | 49 ms / 81 ms / 151 ms |
| One honest scenario, 3 / 5 / 7 clients, processes started from Python | 0.32 s / 0.38 s / 0.48 s |
| The same-model scenario with `run_demo.py`, 5 / 7 clients | 0.8 s / 1.0 s |

## Reading the numbers

- **Starting processes and opening key files** dominates a short run. Nineteen additional training rounds cost only about half a second together, or 25 ms per round for all six processes.
- **The slow password step is intended.** [It slows down guessing](/docs/crypto/key-files.html).
- **Key setup varies,** because the search for primes is random.
- **Recovery about doubles** the computing time of a round. Each client makes a second key pair, shares two secrets and signs once more.
- **More clients cost more,** because each client computes one secret and one mask for every other one. Even with seven clients and three of them missing, a round takes 0.15 s, far below the time limit of 10 s for each step.
- **The hybrid design shows.** Four Diffie-Hellman computations take about 3 ms, and four masks of 101,800 bytes about 0.1 ms.

A real network would add delays that the local machine does not have.
