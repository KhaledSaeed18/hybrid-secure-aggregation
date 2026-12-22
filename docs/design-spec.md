# Protocol Design

This is the technical reference for the code. Every module and test is checked against the numbered rules here (`DS-n`).

## 1. System and threat model

- One server and five clients with fixed identifiers 1 to 5. Each is a separate process on one machine. They talk over TCP on `127.0.0.1`.
- Clients connect only to the server. The server relays every client-to-client message, so it can read, drop, replay, reorder, duplicate or change any message that is not protected.
- **Adversary:** the server is malicious. **Clients are honest.** An outsider on the network is no stronger than the server.
- **Goals:**
  - Confidentiality of each client's update against the server.
  - Authentication of clients to each other.
  - Agreement on the round message, in this exact form: **with defence B on, if any client uploads, then all five clients signed the same fingerprint `h` and the same key-list hash `T` for that round.** Defence A alone gives no agreement; it only keeps the sum hidden when clients disagree.
- **Not goals:** no protection against a server that sends the same malicious model to everyone, returns a false sum, or stops the protocol. No protection against what the sum itself reveals, or against comparing sums across rounds. No dropout handling. No non-repudiation.
- **Limit of the demonstration:** six processes of one user on one laptop only simulate separate machines. A real server could not read a client's disk; here the separation is by convention.

## 2. Protocol constants

All of these are fixed in the client code (`params.py`). **DS-1: no constant in this table, and no defence switch, may be set or changed by a message from the server.**

| Name | Value | Why |
|---|---|---|
| `N_CLIENTS` | 5, identifiers 1..5 | Small enough to follow by hand, large enough to show the attack |
| DH group | RFC 3526 group 15: 3072-bit safe prime `p`, generator `g = 2` | About 128-bit strength (NIST SP 800-57). Published group, so no parameter generation |
| RSA | 3072-bit modulus, `e = 65537` | About 128-bit strength, matches the DH group |
| Signature | RSA-PSS, SHA-256, MGF1 with SHA-256, salt 32 bytes | Randomized padding (RFC 8017) |
| KDF | HKDF with HMAC-SHA-256, output 32 bytes | RFC 5869. A DH secret is a group element, not a uniform key |
| Mask cipher | AES-256 in CTR mode, initial counter block 16 zero bytes | Keystream generator. Zero start is safe only because every key is used once (DS-9) |
| Key-file cipher | AES-256-GCM, nonce 12 random bytes, tag 16 bytes | Confidentiality and integrity of the stored private key |
| Password KDF | PBKDF2 with HMAC-SHA-256, 600,000 iterations, salt 16 random bytes, output 32 bytes | Slows password guessing. The count follows the OWASP guidance for this function |
| Hash | SHA-256 | Fingerprints and the key-list hash |
| Modulus `R` | 2^32 | One mask element is exactly 4 keystream bytes, so masks are uniform with no bias |
| Scale `F` | 2^24 | Fixed-point precision about 6e-8 |
| Clip `C` | 16.0 | Bound on every element of an update (section 8) |
| Model | 784 inputs, 32 hidden units (ReLU), 10 outputs (softmax). `D = 25,450` parameters | The smallest network that shows the attack |
| Training | 1 step, 1 sample, loss = cross-entropy | |
| Timeout | 10 s for each expected message, as one deadline for the whole frame. Sending has the same limit. A client waits without limit for a round to begin, but once the first byte of a frame arrives the rest must follow within 10 s | Dropouts are not handled: a missing message stops the round |

The asymmetric parameters give about 128 bits of strength, which sets the strength of the protocol. AES-256 adds margin but does not raise it.

Measured on a laptop: DH key generation 0.7 ms and one exchange 0.7 ms, RSA-3072 generation 0.2 s, PBKDF2 0.1 s, one mask vector 0.03 ms. Performance is not a constraint.

**Library facts (cryptography 51.0.1, NumPy 2.5.5):**
- The group 15 prime is not shipped by name; it is a constant in `group15.py`, the value published in RFC 3526 section 4. A test rebuilds it from the RFC's formula `p = 2^3072 - 2^3008 - 1 + 2^64 * (floor(2^2942 * pi) + 1690314)` and checks that `p` and `(p-1)/2` are prime.
- Finite-field DH raises a `CryptographyDeprecationWarning`. It still works. **DS-2: exact library versions are pinned in `requirements.txt`** so a later release cannot remove it.
- `exchange()` returns the shared secret as exactly 384 bytes (left-padded). The code asserts this length.
- For this group the library picks a private exponent of about 275 bits, not 3072. This is normal for safe-prime groups (twice the security strength).
- Casting a negative float straight to `uint32` gives 0 in NumPy. Section 8 fixes the only allowed conversion path.

## 3. Long-term keys and key storage

- Each client has one RSA-3072 signing key, generated on the machine by `scripts/setup_keys.py`.
- **DS-3: a private key exists on disk only inside an encrypted key file.** Format, all integers big-endian:

| Field | Bytes | Content |
|---|---|---|
| magic | 12 | ASCII `SECAGG-KF-v1` |
| id | 1 | 1..5 for a client, 0 for the server (section 12a) |
| iterations | 4 | 600000 |
| salt | 16 | random, new on every write |
| nonce | 12 | random, new on every write |
| ciphertext and tag | rest | AES-256-GCM of the PKCS#8 DER private key (unencrypted inside) |

- Key = PBKDF2(password as UTF-8, salt, iterations). Associated data = the first four fields (33 bytes), so the header cannot be changed without failing the tag.
- `load_key_file(path, expected_id, password)` checks in this order: magic; `client id == expected_id`; iterations from 600,000 to 6,000,000; then decryption. The upper limit is needed because the count is used before the tag can be checked: without it a changed file could make loading run for minutes. The caller then checks that the public half of the key equals the roster entry for `expected_id`.
- A wrong password, or a changed byte in the salt, nonce, ciphertext or tag, ends in one error, authentication failed, with no partial output. So does an iteration count changed within the allowed range. A changed magic or client id, and a file given to the wrong client, are rejected by the earlier checks before decryption.
- A key file is written to a temporary file in the same directory, created with mode `0600`, and then moved over the target in one step. A failed write therefore never damages an existing key file, and the file never exists with wider permissions.
- **DS-4: key files and passwords never enter the repository.** Key files live in a directory outside the repository (default `~/.secagg/`), mode `0600`. `.gitignore` blocks key files as a second guard. Passwords are typed at a `getpass` prompt. `run_demo.py` asks for the five passwords and gives each one to its child process through standard input, never through command-line arguments or environment variables. Tests generate random passwords at run time.

With the extension of section 12a the server has a key of its own: `server.key` in the same format with id 0, and its public half in `server.pub` (DER), which the clients read from their own disk.

**Roster.** `roster.json` holds the five public keys (DER, base64) by client id. The setup script writes it; each client reads it from its own disk at start. A roster in which two clients have the same key is rejected.
**DS-5: a client never accepts a public key, a roster, or a participant list from the network as trusted.** The setup script stands in for the public key infrastructure that the paper names as a necessary assumption.

## 4. Messages on the wire

**Byte rules for the whole protocol (DS-12).** Every integer is unsigned big-endian with the width given. Every float is IEEE 754 float64 big-endian (`>f8`). A round number `r` is always 8 bytes, a client id 1 byte, a flag 1 byte, a DH public value 384 bytes left-padded with zeros, a signature 384 bytes. Labels such as `"secagg/kex/v1"` are ASCII with no terminator. `‖` means plain concatenation; it is unambiguous because every field has a fixed width.

Frame: 4-byte length, then 1-byte type, then the body. The length counts the type byte and the body. Maximum 16 MiB.

| Type | Name | Direction | Body |
|---|---|---|---|
| 0 | `HELLO` | client to server | id |
| 1 | `ROUND_START` | server to client | `r` |
| 2 | `KEY_ADVERT` | client to server | `r`, id, DH public value, signature |
| 3 | `KEY_LIST` | server to client | five `KEY_ADVERT` bodies, ids 1 to 5 in order |
| 4 | `ROUND_MSG` | server to client | the round message (section 5) |
| 5 | `FINGERPRINT` | client to server | `r`, id, `h` (32), `T` (32), signature |
| 6 | `FINGERPRINT_LIST` | server to client | five `FINGERPRINT` bodies, ids 1 to 5 in order |
| 7 | `MASKED_UPDATE` | client to server | `r`, id, `D` values of 4 bytes |
| 8 | `RESULT` | server to client | `r`, the raw sum modulo 2^32 as `D` values of 4 bytes. Each client decodes it |
| 9 | `ABORT` | both | `r`, id (0 when the server sends it). No reason code; the reason goes to the local log |

Nothing here is encrypted, on purpose: key adverts and fingerprints are public and signed, and the update is hidden by its masks.

With the extension of section 12a switched on, three bodies are longer: `ROUND_MSG` ends with the server's signature (384 bytes more), each `FINGERPRINT` ends with the server's signature that the client received (841 bytes instead of 457), and `FINGERPRINT_LIST` holds five of those.

The server sends `ROUND_START` only after all five clients have said `HELLO`.

## 5. The round message and its fingerprint

The round message is one byte string with a fixed layout:

| Field | Bytes | Rule on receipt |
|---|---|---|
| magic | 12 | must be ASCII `SECAGG-RM-v1` |
| round | 8 | must equal the round of `ROUND_START` |
| client count, then ids | 1 + 5 | must be exactly 5, then 1,2,3,4,5 |
| inputs, hidden, outputs | 4 + 4 + 4 | must be 784, 32, 10 |
| activation, loss | 1 + 1 | must be 1 (ReLU), 1 (softmax cross-entropy) |
| learning rate | 8 (float64) | finite and `0 <= lr <= 1`. Zero is accepted on purpose (section 10) |
| local steps, batch size | 4 + 4 | must be 1, 1 |
| `W1`, `b1`, `W2`, `b2` | 8 × 25,450 (float64, row order) | every value finite and at most 10^6 in absolute value |

- Total length is fixed (56 header bytes + 203,600 = 203,656 bytes). The parser rejects any other length, so there are no trailing or missing bytes.
- **DS-6: the fingerprint is `h = SHA-256(the exact bytes received)`.** The client keeps that one byte string unchanged, hashes it, and parses the same bytes. It never re-encodes, and it never accepts a second round message in the same round (section 6).
- **DS-15: whether a client aborts never depends on its private sample.** Every check a client makes uses only public data: the bytes it received and its constants. The limit of 10^6 on the weights exists for this rule. With weights that small and a sample in `[0, 1]`, every value in the training step is far below the largest float64, so the update is always finite and the non-finite check of section 8 can never fire because of the sample. Without the limit a server could choose weights that overflow for some samples and not for others, and learn one bit from which clients abort.
- **DS-7: everything that influences what a client computes is either inside the round message or a constant of section 2.** There is no other channel for settings. Binding only the weights could be bypassed by sending every client the same weights and a learning rate of zero to the non-targets.

## 6. One round, step by step

**0. Start.** The server sends `ROUND_START(r)`. **DS-8: a client refuses a round number that is not greater than the last one it accepted.** The counter is kept in memory by the process and moves forward when `ROUND_START` is accepted, even if the round later aborts. A restarted client loses the counter; what protects it then is that its DH key is new, so `T` changes and old fingerprints no longer verify.

**1. Key agreement.** Each client `i` creates a new DH key pair and sends `KEY_ADVERT` with
`sig = Sign_i("secagg/kex/v1" ‖ r ‖ i ‖ pub_i)`.
The server answers with `KEY_LIST`. For each position `j` = 1..5 the client requires: the entry's id is `j`; its round is `r`; `2 <= pub_j <= p-2`; and the signature verifies under roster key `j` over bytes **the client builds itself** from its own `r`, `j` and the received `pub_j`. Its own entry must be byte-identical to what it sent. Any failure: abort.
Each client computes the key-list hash `T = SHA-256("secagg/keys/v1" ‖ r ‖ 1 ‖ pub_1 ‖ 2 ‖ pub_2 ‖ ... ‖ 5 ‖ pub_5)`.

A subgroup check (`pub^((p-1)/2) mod p = 1`) is left out on purpose: clients are honest and every value is signed, and the check costs about 0.1 s per value in Python. The range check stays.

**2. Round message.** The server sends `ROUND_MSG`. The client computes `h` (DS-6), then parses and checks it (section 5). Any failure: abort.

**3. Defence B (if switched on).** Each client sends `FINGERPRINT` with
`sig = Sign_i("secagg/fp/v1" ‖ r ‖ i ‖ h_i ‖ T_i)`.
The server answers with `FINGERPRINT_LIST`. For each position `j` = 1..5 the client requires: the entry's id is `j`; its round is `r`; its `h` equals the client's own `h`; its `T` equals the client's own `T`; and the signature verifies under roster key `j` over bytes **the client builds itself** from its own `r`, `h`, `T` and the position `j`, never from the received fields. Its own entry must be byte-identical to what it sent. Otherwise it aborts **and uploads nothing**. This step finishes before step 4 starts: after an upload it is too late.

*Why the position rule matters:* without it the server could send a client five copies of that client's own fingerprint. Every signature and value would match and the attack would pass with B on.

**4. Training and masking.** The client computes its update, encodes it (section 8) and masks it (section 7). With defence A switched on, the mask keys depend on `h`. It sends `MASKED_UPDATE`.

**5. Aggregation.** The server adds the five masked updates modulo 2^32 and sends the raw sum in `RESULT`. If any update is missing the round stops.

**Client states (DS-13).** In each state exactly one message type is legal.

| State | Legal message | Then |
|---|---|---|
| `IDLE` | `ROUND_START` with a greater `r` | send `KEY_ADVERT`, go to `WAIT_KEY_LIST` |
| `WAIT_KEY_LIST` | `KEY_LIST` | check, compute `T`, go to `WAIT_ROUND_MSG` |
| `WAIT_ROUND_MSG` | `ROUND_MSG` | compute `h`, check. B on: send `FINGERPRINT`, go to `WAIT_FP_LIST`. B off: step 4, go to `WAIT_RESULT` |
| `WAIT_FP_LIST` | `FINGERPRINT_LIST` | check, step 4, go to `WAIT_RESULT` |
| `WAIT_RESULT` | `RESULT` | decode, go to `IDLE` |

While a round is running, any other message (a duplicate, an early one, a second `ROUND_MSG`, a `ROUND_START` in the middle of a round), any failed check and any timeout abort the round. In `IDLE` there is no round to abort: a `ROUND_START` with a round number that is not greater is refused with `ABORT`, and every other message is ignored. On abort the client erases its DH private key and mask keys, sends `ABORT`, uploads nothing, and returns to `IDLE`, where only a greater round number is accepted. DH private keys and mask keys are also erased at the end of every completed round.

**Defence switches.** Both default to on. They are set when the client is started, from its local configuration. All five clients of a run must use the same setting; a mixed setting makes honest masks fail to cancel. The server has its own start-up setting that says whether to expect the fingerprint step. It never tells clients their switches.

## 7. Mask derivation and masking

For client `i` and every other client `j`, with `lo = min(i,j)`, `hi = max(i,j)`:

1. `s = DH(private_i, pub_j)`, 384 bytes.
2. `k = HKDF(input = s, no salt, info = "secagg/mask/v1" ‖ r ‖ lo ‖ hi ‖ flag ‖ [h_i], length 32)`.
   `flag` is 1 and `h_i` (32 bytes) is present when defence A is on; `flag` is 0 and `h_i` is absent when it is off.
3. `m_ij` = the first `4 × D` bytes of the AES-256-CTR keystream under `k` (encrypt zeros, counter block zero), read as `D` unsigned 32-bit big-endian integers.
4. `y_i = q_i + sum over j > i of m_ij - sum over j < i of m_ij`, all modulo 2^32. Exactly four masks are required, one per other client; anything else is an error.

- **DS-9: every mask key is used for one vector in one round.** This holds because DH keys are new in every round and the round number is in `info`. Reusing a mask across rounds would reveal the difference of two updates.
- Both clients of a pair derive the same `k` only if they hold the same secret **and**, with defence A, the same fingerprint. Then `m_ij = m_ji` and the pair cancels in the sum.
- If only some clients upload, the server learns nothing: each uploaded vector still carries masks shared with the clients that did not upload.
- No salt: RFC 5869 allows it, and the input already has high entropy.
- The mask works like a one-time pad modulo 2^32, but with an AES keystream the hiding is computational, not perfect.
- **DS-10: the protocol is written from the primitives.** No mask generator, key schedule or aggregation code is taken from a federated learning framework.

## 8. Number encoding and the overflow bound

The update is `u = -learning_rate × gradient`, flattened in the order `W1, b1, W2, b2` (`D` float64 values).

- Encode: if any value of `u` is not finite, abort. Otherwise `q = round_half_even(clip(u, -C, C) × F)` with `|q| <= C × F = 2^28`.
- **DS-14: the only conversion path is float64, `rint`, `int64`, reduce modulo 2^32, `uint32`.** A direct cast from float to `uint32` turns negative values into 0.
- Decode a sum `S` in `[0, 2^32)`: if `S >= 2^31` subtract 2^32; divide by `F`.

**Bound.** Each client clips its own values, so the bound does not depend on what the server sends. For five clients `|sum of q| <= 5 × 2^28 = 1,342,177,280`, which is less than `2^31 = 2,147,483,648`. So the true sum always lies in the signed 32-bit range and decoding is exact. With these constants the limit is 7 clients; more clients need new constants.

Scaling by a power of two and rounding are exact in float64. The gradient itself comes from floating-point matrix products, so it is only guaranteed identical when the same code computes it. The numeric check therefore compares the sum with the encoded vectors `q_i` **that the clients actually used**, read through a test-only hook. That comparison is an **exact integer equality**.

## 9. Model and training step

`z1 = W1·x + b1`, `a1 = max(z1, 0)`, `z2 = W2·a1 + b2`, `p = softmax(z2)`, loss `= -log p[label]`.

Gradient: `d2 = p - onehot(label)`; `gW2 = d2·a1ᵀ`; `gb2 = d2`; `d1 = (W2ᵀ·d2)` where `z1 > 0` and 0 elsewhere; `gW1 = d1·xᵀ`; `gb1 = d1`. The ReLU derivative at exactly 0 is defined as 0.

Written by hand in NumPy with float64. A test compares the gradient with finite differences. Each client holds one sample: a 28×28 image of a digit with values in `[0, 1]`, and its label. The built-in samples are drawn from a small bitmap font (`data.py`), so the project needs no download.

## 10. The attack (gradient suppression)

`attack.py` holds a malicious server. It picks a target `t`.

- To `t` it sends the honest round message.
- To every other client it sends the same message with `W1 = 0` and `b1 = -1`. Then `z1 < 0` for every input, the hidden layer outputs zero, and `gW1`, `gb1` and `gW2` are exactly zero. `gb2` is not zero: the paper notes that the bias of the last layer cannot be suppressed.
- After aggregation, the sum over the positions of `W1`, `b1` and `W2` (the "attacked positions") equals the target's encoded update exactly.

With the recovered update the server can rebuild the target's image: for a hidden unit `k` with non-zero `gb1[k]`, the input is `gW1[k, :] / gb1[k]`, because `gW1 = d1·xᵀ` and `gb1 = d1` (section 9). `reconstruct_input` does this.

Second variant, used to test DS-7: the same weights to everyone, with the learning rate set to 0 for the non-targets. Their whole update is then zero, so the sum equals the target's update at **all** `D` positions.

## 11. Defences and expected outcomes

The table is the acceptance test of the project. In every row all five clients use the same switches.

| Server | A | B | Expected result |
|---|---|---|---|
| Honest | any | any | Sum equals the true sum of the five encoded updates, exactly |
| Suppression attack | off | off | Sum at the attacked positions equals the target's update, exactly. The attack works |
| Suppression attack | **on** | off | All clients upload. The four masks between the target and the others do not cancel. The sum is not the true sum and does not equal the target's update. No client notices |
| Suppression attack | off | **on** | Fingerprints differ. Every client aborts before uploading. The server receives no masked update |
| Suppression attack | on | on | Same as the row above, because B acts first |
| Learning-rate variant | off | off | Sum equals the target's update at all positions |
| Learning-rate variant | on / off | off / on | As the two single-defence rows above |

The single-defence rows are tested separately, since with both on B hides any fault in A.

**How this differs from the paper.** In section 7.1 the paper (Pasquini, Francati and Ateniese, ACM CCS 2022, arXiv 2111.07380) replaces the mask generator by a function of the shared secret and the parameters the client received. Here a SHA-256 fingerprint of the whole round message goes into the key derivation instead, which relies on the collision resistance of SHA-256 and covers the training settings as well as the weights. For the signature check the paper has clients send each other the parameters or their hash, signed, with public keys known in advance; this design is the same, with the round number and key-list hash added so a signature from another run cannot be reused. The paper calls these defences heuristic and says they do not stop all attacks. This project claims the same and no more.

## 12a. Extension: signed round messages and evidence

Defence B stops the attack, but it leaves the clients with nothing to show afterwards: a client that sees another fingerprint cannot prove to anyone that the **server** caused it. This extension adds that proof. It is optional and changes nothing in the rounds described above when it is off.

**The server gets a signing key** (RSA-3072, PSS, the same parameters as the clients). The clients hold its public key on their own disk, next to the roster (DS-5).

**The server signs every round message.** It appends to the `ROUND_MSG` body a signature over

```
"secagg/model/v1" ‖ r (8) ‖ T (32) ‖ h (32)
```

where `h` is the fingerprint of the round message it sends to that client and `T` is the hash of the key list of the round (section 6, step 1). A client with the extension on aborts unless this signature verifies with its own `h` and `T`. `T` is in the signed bytes because it holds five fresh Diffie-Hellman values: it ties the signature to this one run of this one round.

**Each client passes the server's signature on.** Its `FINGERPRINT` body becomes the 457 bytes of section 6 followed by the server's signature it received (384 bytes), 841 bytes in all. The server relays them as before.

**A client that sees a different fingerprint keeps evidence.** Before it checks the fingerprint list (and aborts), it looks at every other entry `j`. If the entry has the right round and position, the same `T`, a **different** `h`, a valid signature of client `j` and a valid signature of the server on that `h`, the client stores an evidence record:

| Field | Bytes |
|---|---|
| magic `SECAGG-EV-v1` | 12 |
| round number `r` | 8 |
| key-list hash `T` | 32 |
| statement 1: client id, `h`, client signature, server signature | 1 + 32 + 384 + 384 |
| statement 2: the same four fields for the other client | 801 |

1,654 bytes in all. Anyone who has the roster and the server's public key can check it without talking to anybody: two clients each signed which round message they received in the same round with the same key list, the two fingerprints differ, and the server signed both. An honest server signs one round message per round, so the record shows that the server sent different round messages.

Rules:

- **DS-16: evidence is never needed for privacy.** Whether a client uploads is decided by defence B alone, exactly as before. Finding evidence, or failing to find it, changes no decision. The evidence check uses only public data (DS-15).
- **DS-17: a record needs all four signatures.** The two client signatures matter: without them, somebody who replays an old key list to a restarted honest server could collect two server signatures for the same `r` and `T`. No honest client signs a fingerprint in such a replayed run.

Limits, stated plainly:

- The evidence is **best effort**. A server that withholds or damages the fingerprint list, or gives the clients different key lists, is still stopped by defence B (nobody uploads), but leaves no record.
- The record convinces a third party only under the threat model of section 1 (honest clients). Two clients that work together against an honest server that reuses round numbers after a restart could build a false record. A real deployment would make the server keep its round counter on disk.
- The record names two clients and reveals the fingerprints of their round messages, nothing about their samples.

## 12. Code layout

```
src/secagg/
  params.py     constants of section 2
  group15.py    the RFC 3526 prime
  keystore.py   save_key_file, load_key_file                      (section 3)
  identity.py   generate_signing_key, sign, verify, Roster        (section 3)
  kex.py        new_dh_key, make_advert, check_key_list, shared_secret, key_list_hash   (section 6.1)
  masks.py      derive_mask_key, mask_vector, apply_masks         (section 7)
  encoding.py   encode_update, decode_sum                         (section 8)
  roundmsg.py   RoundMessage, encode, parse, fingerprint          (section 5)
  model.py      init_weights, gradient, flatten, unflatten        (section 9)
  wire.py       send_frame, recv_frame, message types             (section 4)
  fingerprints.py  make_fingerprint, check_fingerprint_list       (section 6.3, defence B)
  data.py       digit_image, default_sample                       (section 9)
  client.py     the client state machine                          (section 6)
  server.py     the honest server                                 (section 6)
  attack.py     the malicious server, recover_target_update, reconstruct_input   (section 10)
  local.py      run_round: a whole round in one process           (DS-11)
  enrol.py      create_keys, load_identity: keys on disk          (section 3)
  net.py        serve, run_client: the state machines over TCP    (sections 4 and 6)
  demo.py       run_scenario: six real processes and the numeric check   (section 11)
  training.py   several rounds, compared with unprotected averaging
  evidence.py   signed round messages and evidence records           (section 12a)
  trace.py      the message flow of one round as a table and a picture
scripts/        setup_keys.py, run_server.py, run_client.py, run_demo.py,
                run_training.py, verify_evidence.py, show_round.py
tests/          one test file per module, plus test_rounds.py for section 11
```

The exact interface of the round modules is in [interfaces.md](interfaces.md).

**DS-11: the protocol logic is separate from the sockets.** Client and server are state machines that take a message and return messages, so a whole round can be tested in one process as well as with six real processes.

## 13. Tests

Normal operation: every module alone; an honest round in memory and over sockets; exact sum equality.

Invalid and adversarial inputs, each expected to end in a clean abort or error. **A negative test must fail for the reason it names:** a bad value is wrapped in an otherwise valid message with a valid signature, so the check under test is the one that rejects it.

| Area | Cases |
|---|---|
| Key file | wrong password; one changed byte in each field; file loaded as another client; low iteration count; key that does not match the roster |
| Key agreement | forged signature; signature by a key not in the roster; advert from another round; public value 0, 1, `p-1`, `p`, each validly signed; duplicated entry; entries in the wrong order; own entry changed |
| Round message | wrong length; wrong magic; wrong round; changed participant list; non-finite weight; a weight above the limit; learning rate out of range; weights at the limit give a finite update for every sample; changing any single field changes `h` |
| Defence B | missing fingerprint; different `h` and different `T`, each validly signed; five copies of the client's own entry; one entry replaced by a copy of another; fingerprint replayed from an earlier round; forged signature |
| State machine | second `ROUND_MSG` after the fingerprint step; duplicate and early messages; `ROUND_START` in the middle of a round; repeated round number; timeout |
| Masks | pair masks cancel; a different round, pair or fingerprint gives a different key; mixed defence switches do not cancel |
| Encoding | small negative values; values at `±C`, beyond `±C`, NaN and infinity; five clients all at `+C` and all at `-C` decode exactly |
| Rounds | every row of the table in section 11; a missing client stops the round |
