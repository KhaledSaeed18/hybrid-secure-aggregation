---
title: "The programs"
description: "Nine scripts, and what each is for."
---

| Script | Purpose |
|---|---|
| `setup_keys.py` | Creates the encrypted key files and the roster, for 3 to 7 clients; optionally the server's key |
| `run_demo.py` | Runs chosen scenarios with one process for each party and prints a result table |
| `run_server.py` | Starts one server, honest or malicious |
| `run_client.py` | Starts one client, with either defence switched off if wanted |
| `run_training.py` | Trains over several rounds and compares with unprotected averaging |
| `verify_evidence.py` | Checks an evidence record with public keys only |
| `show_round.py` | Shows every message of one round as a table or a picture |
| `run_web.py` | Serves this web site on your computer |
| `build_site.py` | Records every round and writes the web site as plain files |

`run_demo.py` is the main one. It starts one server and one process for each client of the roster, passes each client its password through standard input, and compares each result with what the design predicts. It ends with exit status 0 only if every scenario gave the expected result, so it can serve as a test itself.

Every script that reads the roster prints the number of clients that it found, and refuses an unsuitable scenario, target or option *before* it asks for a password.

`--help` lists the options of each script. The [guides](/docs/guides/install.html) show how to use them.

## The round view

`show_round.py` runs one round in one process, with keys made in memory, and lists its messages. It needs no key file. In an attacked round, one line gives the server away:

```
 1  server  -> clients  ROUND_START            8 bytes  same for all
 2  clients -> server   KEY_ADVERT           777 bytes
 3  server  -> clients  KEY_LIST            3885 bytes  same for all
 4  server  -> clients  ROUND_MSG         203656 bytes  DIFFERENT per client
 5  clients -> server   FINGERPRINT          457 bytes
 6  server  -> clients  FINGERPRINT_LIST    2285 bytes  same for all
 7  clients -> server   ABORT                  9 bytes
 8  server  -> clients  ABORT                  9 bytes  same for all
outcome: aborted, masked updates received: 0
```

With `--svg FILE` it also draws the round:

<figure><img src="/figures/attack-defence-b.svg" alt="The attacked round as a picture: the round message differs between clients, and after the fingerprint list every client aborts." loading="lazy"><figcaption>The same round as a picture.</figcaption></figure>
