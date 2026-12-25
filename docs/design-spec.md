# Protocol Design

This is the technical reference for the code. Every module and test is checked against the numbered rules here (`DS-n`).

## 1. System and threat model

- One server and `n` clients with the identifiers 1 to `n`. `n` is 3 to 7, and 5 unless something else is chosen (section 2, "The number of clients"). Each is a separate process on one machine. They talk over TCP on `127.0.0.1`.
- Clients connect only to the server. The server relays every client-to-client message, so it can read, drop, replay, reorder, duplicate or change any message that is not protected.
- **Adversary:** the server is malicious. **Clients are honest.** An outsider on the network is no stronger than the server.
- **Goals:**
  - Confidentiality of each client's update against the server.
  - Authentication of clients to each other.
  - Agreement on the round message, in this exact form: **with defence B on, if any client uploads, then all `n` clients of its roster signed the same fingerprint `h` and the same key-list hash `T` for that round.** Defence A alone gives no agreement; it only keeps the sum hidden when clients disagree.
- **Not goals:** no protection against a server that sends the same malicious model to everyone (section 12d shows this limit), returns a false sum, or stops the protocol. No protection against what the sum itself reveals, or against comparing the sums of several rounds or runs. No dropout handling (a missing client ends the round, unless the extension of section 12b is on). No non-repudiation.
- **Limit of the demonstration:** processes of one user on one laptop only simulate separate machines. A real server could not read a client's disk; here the separation is by convention.

## 2. Protocol constants

All of these are fixed in the client code (`params.py`). **DS-1: no constant in this table, and no defence switch, may be set or changed by a message from the server.** The server does choose the learning rate and the number of local steps, through the round message, but only inside the limits that the client has built in (section 5).

| Name | Value | Why |
|---|---|---|
| Number of clients | At least `MIN_CLIENTS` = 3, at most `MAX_CLIENTS` = 7, `DEFAULT_CLIENTS` = 5 | Five is small enough to follow by hand and large enough to show the attack. The limits are explained below |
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
| Training | 1 to `MAX_LOCAL_STEPS` = 10 local steps per round, 1 sample, loss = cross-entropy. The server's default is 1 step | One step is the smallest case that shows the attack. The limit is explained in section 9 |
| Timeout | A client waits 10 s for each expected message, as one deadline for the whole frame. The server waits 10 s for each step, as one deadline for all clients together, which a message does not restart. Sending has the same limit. A client waits without limit for a round to begin, but once the first byte of a frame arrives the rest must follow within 10 s | If a message restarted the server's deadline, a client could hold up a round without end, and the clients that answered first would have given up already. Dropouts are not handled: a missing message stops the round, unless the extension of section 12b is on (it also has its own time limits) |

The asymmetric parameters give about 128 bits of strength, which sets the strength of the protocol. AES-256 adds margin but does not raise it.

Measured on a laptop: DH key generation 0.7 ms and one exchange 0.7 ms, RSA-3072 generation 0.2 s, PBKDF2 0.1 s, one mask vector 0.03 ms. Performance is not a constraint.

### The number of clients

The clients that take part in a run are its **cohort**. Their identifiers are always 1 to `n`, without gaps. Where this document gives a single number for a size, it is the one for five clients; section 4 has the sizes for every `n`.

| `n` | Largest possible sum, `n × 2^28` (section 8) | Threshold `t` of recovery (section 12b) | Clients that may be missing with recovery |
|---|---|---|---|
| 3 | 805,306,368 | 3 | none, so recovery is refused |
| 4 | 1,073,741,824 | 3 | 1 |
| 5 | 1,342,177,280 | 3 | 2 |
| 6 | 1,610,612,736 | 4 | 2 |
| 7 | 1,879,048,192 | 4 | 3 |

**DS-28: a client takes the number of clients from its own roster and from nowhere else.** The roster lies on its own disk (DS-5) and must hold exactly the identifiers 1 to `n`. What the server sends is only compared with it: the length of every list, and the client count and the identifiers in the round message. So the server cannot make the cohort smaller than the client believes. Without recovery every sum covers the whole cohort; with recovery the server may shrink the sum to `t` clients (section 12b). The server has a setting of its own, given when it is started; it never sends it as an instruction. The programs that start all processes read the number from the roster before they ask for a password. In the code the number is a value that is passed on (`Cohort`), not a global that somebody could change.

**Why at most 7.** Eight clients could reach a sum of exactly `2^31`, which would decode as `-2^31` (section 8).

**Why at least 3.** Against the server: three is the smallest number of updates that one sum may cover, with recovery too (DS-29). This hides an update only with defence A or B on; with both off, the attack of section 10 isolates one update for every `n`. With two, the sum and either update would give the other. Besides, every client gets the sum, so with two clients each would learn the other's update; other clients are outside the threat model, but the result would make no sense. Three is a lower limit, not advice: with three clients an update hides among only two others. The floor holds **for one round**; "Limit: two runs with different numbers of clients" below and section 12b say what several rounds or runs reveal.

**If the parties disagree about the number,** a sum comes out only for a group whose members all have the same roster and all took part in steps 1 to 3 of section 6. It is then an ordinary round of that group: without recovery the sum covers all of them, with recovery at least `t`. Any other mixture gives no readable sum:

- *A client has another number than the server.* The first message whose length depends on `n` is the key list. The client aborts there and uploads nothing.
- *What the other clients do then.* With defence B or recovery on, nobody uploads, because both need a message from every client first. With both off, some clients may have uploaded already. Their uploads stay hidden (section 7): each carries a mask shared with a client that has not uploaded.
- *The server expects more clients than there are.* It waits for them without a limit, as it does for clients that have not been started yet (section 2, timeout). No round begins. The server says for how many clients it waits.
- *The server expects fewer.* A client with a higher identifier takes no part: the server closes its connection and prints the identifier and the number it expects. The client receives nothing but the closed connection. If the client comes after the last expected one, its connection stays unanswered until the server ends, or is refused. The client script ends with status 1 if no round has begun when its connection ends. The clients that the server does expect abort at the key list if their roster is larger too. If their roster has the server's number, they run an ordinary round without the additional client.
- *A malicious server gives each client a key list of the length that this client expects.* With defence B or recovery on, a client goes on only if all clients of its own roster hold the same `T`, and so have the same roster. With both off, all of them may upload. A set of uploads gives a readable sum only if every mask in it cancels. So every client named in the roster of a member must be in the set, and must have that member in its own roster. With rosters of the form 1 to `n` this leaves only sets whose members all have the same roster and are all there, at least three.

**`T` and `h` name the number.** The input of `T` has one entry of fixed length for each client, so two different numbers give inputs of different length. The round message contains the number. Equal hashes for two different numbers would be a collision of SHA-256. A signed fingerprint, a signed survivor list and an evidence record therefore belong to one number of clients. A key advert does not name the number. With defence B or recovery on it does not need to, because what counts is `T`; with both off, the argument of the previous paragraph holds: masks cancel only within a complete group with one roster.

**Limit: two runs with different numbers of clients.** Two runs with `n1 > n2` clients, the same model and the same samples, differ by the sum of the updates of the clients `n2 + 1` to `n1`, exactly. Runs with 5 and 4 clients give the update of client 5; runs with 7 and 5 give the sum of the updates of 6 and 7, only two; runs with every number from 3 to 7 give the updates of clients 4 to 7 one by one. This needs no recovery and no attack, new keys do not prevent it, and neither defence sees anything wrong. The server cannot change the number (DS-28), but it chooses the model, so it can always use a change. **In this demonstration the limit always applies:** the honest server starts every run from the same seed, and every client's sample is fixed by its identifier, so an honest server that only keeps its sums can already subtract. A different seed would not help against a malicious server. It is a case of comparing the sums of several runs, which section 1 excludes, and the guarantee of three updates per sum is a guarantee for one round. Real clients would have new data; this project has no option for that. A test shows the subtraction and rebuilds the image of the client that was left out.

**With five clients** every message, every key file and every numeric result is the same as before the number could be chosen. A test compares the messages with recorded ones (section 13). Around them, this is different also with five clients:

- Every script that reads the roster prints the number of clients in it. The server prints for how many clients it waits, and names the identifier of a client that it turns away. This is the server's own output: the client receives only a closed connection, nothing that it acts on (DS-1, DS-28).
- A client whose connection ends before a round has begun gives status 1. It was 0.
- `setup_keys.py` refuses existing files before it asks for passwords, not after. It counts the key files of the clients 6 and 7 as existing files, and `--overwrite` deletes them.
- The scripts that need the roster report a bad one before they ask for passwords.
- A roster with 3, 4, 6 or 7 entries was an error and is now valid. So are the identifiers 6 and 7 in a key file, an evidence record and `default_sample`.
- `run_client.py --id 6` and `run_demo.py --target 6` were usage errors (status 2); with a roster for five they now end with status 1, because the roster decides. `--id 8` and `--target 8` stay usage errors.
- Help texts that said "five" or "two" become general ("every client", "a few clients"), because `--help` is printed before a roster is read: the description of `setup_keys.py`, the help of `--recovery` and `--same-password`. Lines printed after the roster has been read name its number: the password prompt for all clients (`all 5 clients`, where it said `all five clients`), the count of uploads of `run_demo.py` and the column of correctly classified samples of `run_training.py`.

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
| id | 1 | 1 to 7 for a client, 0 for the server (section 12a). Whether the client belongs to the cohort is decided by the roster |
| iterations | 4 | 600000 |
| salt | 16 | random, new on every write |
| nonce | 12 | random, new on every write |
| ciphertext and tag | rest | AES-256-GCM of the PKCS#8 DER private key (unencrypted inside) |

- Key = PBKDF2(password as UTF-8, salt, iterations). Associated data = the first four fields (33 bytes), so the header cannot be changed without failing the tag.
- `load_key_file(path, expected_id, password)` checks in this order: magic; `client id == expected_id`; iterations from 600,000 to 6,000,000; then decryption. The upper limit is needed because the count is used before the tag can be checked: without it a changed file could make loading run for minutes. The caller then checks that the public half of the key equals the roster entry for `expected_id`.
- A wrong password, or a changed byte in the salt, nonce, ciphertext or tag, ends in one error, authentication failed, with no partial output. So does an iteration count changed within the allowed range. A changed magic or client id, and a file given to the wrong client, are rejected by the earlier checks before decryption.
- A key file is written to a temporary file in the same directory, created with mode `0600`, and then moved over the target in one step. A failed write therefore never damages an existing key file, and the file never exists with wider permissions.
- **DS-4: key files and passwords never enter the repository.** Key files live in a directory outside the repository (default `~/.secagg/`), mode `0600`. `.gitignore` blocks key files as a second guard. Passwords are typed at a `getpass` prompt. `run_demo.py` asks for the password of each client and gives each one to its child process through standard input, never through command-line arguments or environment variables. Tests generate random passwords at run time.

With the extension of section 12a the server has a key of its own: `server.key` in the same format with id 0, and its public half in `server.pub` (DER), which the clients read from their own disk.

**Roster.** `roster.json` holds the public key of every client (DER, base64) by client id. The setup script writes it; each client reads it from its own disk at start. The ids must be exactly 1 to `n` with `n` from 3 to 7, and this is where a client gets `n` (DS-28). A roster in which two clients have the same key is rejected. **DS-30: the roster states its own size.** Since the number of clients comes from the roster, a roster that lost an entry must not pass as a smaller one: in the demonstration all processes read the same file, and the next run would then lead to the limit of section 2. A roster for 3, 4, 6 or 7 clients therefore has a field `"size": n`, a JSON integer, and the number of entries must equal it. A roster without the field is a roster of the old format and must have exactly five entries, so the files of five clients keep their bytes and an old home keeps working. `"size": 5`, a size that is not an integer (`true`, `7.0`) and a size that does not agree with the entries are refused, so each number has exactly one form. This catches one lost entry. Two changes made together (the field and an entry) give a valid smaller roster; changing the file on purpose remains possible for whoever can write to the key directory, which is why that directory must be closed to others (section 3). Every script that reads the roster also prints the number of clients it has found.
**DS-5: a client never accepts a public key, a roster, or a participant list from the network as trusted.** The setup script stands in for the public key infrastructure that the paper names as a necessary assumption.

**Set-up for another number.** `setup_keys.py --clients N` creates `N` key files and a roster with `N` entries. If the directory already holds a roster, the key file of any client from 1 to 7, or (with `--server-key`) `server.key` or `server.pub`, the script writes nothing, unless `--overwrite` is given. With `--overwrite` it names the key files of clients above `N` before it asks for a password, puts the new files in place, and then deletes those files. It tries every one of them. If a deletion fails, the new set-up is complete all the same: the script names the files it wrote and every file that is left, and ends with status 1. Should such a file be left behind, because the script was stopped in between, it is of no use: a client whose id is not in the roster cannot start, and all keys in the roster are new.

## 4. Messages on the wire

**Byte rules for the whole protocol (DS-12).** Every integer is unsigned big-endian with the width given. Every float is IEEE 754 float64 big-endian (`>f8`). A round number `r` is always 8 bytes, a client id 1 byte, a flag 1 byte, a DH public value 384 bytes left-padded with zeros, a signature 384 bytes. Labels such as `"secagg/kex/v1"` are ASCII with no terminator. `‖` means plain concatenation; it is unambiguous because every field has a fixed width. A list has one entry for each client of the cohort, so its length depends on `n`. The receiver knows `n` already (DS-28) and accepts one length only.

Frame: 4-byte length, then 1-byte type, then the body. The length counts the type byte and the body. Maximum 16 MiB.

| Type | Name | Direction | Body |
|---|---|---|---|
| 0 | `HELLO` | client to server | id |
| 1 | `ROUND_START` | server to client | `r` |
| 2 | `KEY_ADVERT` | client to server | `r`, id, DH public value, signature |
| 3 | `KEY_LIST` | server to client | `n` `KEY_ADVERT` bodies, ids 1 to `n` in order |
| 4 | `ROUND_MSG` | server to client | the round message (section 5) |
| 5 | `FINGERPRINT` | client to server | `r`, id, `h` (32), `T` (32), signature |
| 6 | `FINGERPRINT_LIST` | server to client | `n` `FINGERPRINT` bodies, ids 1 to `n` in order |
| 7 | `MASKED_UPDATE` | client to server | `r`, id, `D` values of 4 bytes |
| 8 | `RESULT` | server to client | `r`, the raw sum modulo 2^32 as `D` values of 4 bytes. Each client decodes it |
| 9 | `ABORT` | both | `r`, id (0 when the server sends it). No reason code; the reason goes to the local log |

Nothing here is encrypted, on purpose: key adverts and fingerprints are public and signed, and the update is hidden by its masks.

With the extension of section 12a switched on, three bodies are longer: `ROUND_MSG` ends with the server's signature (384 bytes more), each `FINGERPRINT` ends with the server's signature that the client received (841 bytes instead of 457), and `FINGERPRINT_LIST` holds `n` of those.

With the extension of section 12b switched on, `KEY_ADVERT` has 1,161 bytes and there are six more message types, 10 to 15: `SHARES`, `SHARE_LIST`, `SURVIVORS`, `SURVIVOR_SIG`, `UNMASK_REQUEST` and `UNMASK_SHARES`. Section 12b gives their bodies.

The server sends `ROUND_START` only after all `n` clients have said `HELLO`.

**Sizes that depend on the number of clients,** in bytes. All other bodies have the same size for every `n`, and so has the evidence record of section 12a.

| Body | Formula | 3 | 4 | 5 | 6 | 7 |
|---|---|---|---|---|---|---|
| `KEY_LIST` | `777 n` | 2,331 | 3,108 | 3,885 | 4,662 | 5,439 |
| `ROUND_MSG` | `203,651 + n` | 203,654 | 203,655 | 203,656 | 203,657 | 203,658 |
| `FINGERPRINT_LIST` | `457 n` | 1,371 | 1,828 | 2,285 | 2,742 | 3,199 |
| `ROUND_MSG`, signed (12a) | `204,035 + n` | 204,038 | 204,039 | 204,040 | 204,041 | 204,042 |
| `FINGERPRINT_LIST`, signed (12a) | `841 n` | 2,523 | 3,364 | 4,205 | 5,046 | 5,887 |
| `KEY_LIST` with recovery (12b) | `1,161 n` | – | 4,644 | 5,805 | 6,966 | 8,127 |
| `SHARES` | `9 + 796 (n - 1)` | – | 2,397 | 3,193 | 3,989 | 4,785 |
| `SHARE_LIST` | `8 + 796 (n - 1)` | – | 2,396 | 3,192 | 3,988 | 4,784 |
| `SURVIVORS` | `8 + n` | – | 12 | 13 | 14 | 15 |
| `SURVIVOR_SIG` | `393 + n` | – | 397 | 398 | 399 | 400 |
| `UNMASK_REQUEST` | `8 + 385 n` | – | 1,548 | 1,933 | 2,318 | 2,703 |
| `UNMASK_SHARES` | `9 + 384 n` | – | 1,545 | 1,929 | 2,313 | 2,697 |

## 5. The round message and its fingerprint

The round message is one byte string with a fixed layout:

| Field | Bytes | Rule on receipt |
|---|---|---|
| magic | 12 | must be ASCII `SECAGG-RM-v1` |
| round | 8 | must equal the round of `ROUND_START` |
| client count, then ids | 1 + `n` | must be exactly the client's own `n`, then 1 to `n` (DS-28) |
| inputs, hidden, outputs | 4 + 4 + 4 | must be 784, 32, 10 |
| activation, loss | 1 + 1 | must be 1 (ReLU), 1 (softmax cross-entropy) |
| learning rate | 8 (float64) | finite and `0 <= lr <= 1`. Zero is accepted on purpose (section 10) |
| local steps | 4 | 1 to 10 (`MAX_LOCAL_STEPS`). Zero is refused, because a round without training has no use. The defences do not depend on this: a learning rate of zero has the same effect and is accepted |
| batch size | 4 | must be 1 |
| `W1`, `b1`, `W2`, `b2` | 8 × 25,450 (float64, row order) | every value finite and at most 10^6 in absolute value |

- The total length is fixed for a given `n`: `51 + n` header bytes and 203,600 for the weights, with five clients 56 + 203,600 = 203,656 bytes. The parser rejects any other length, so there are no trailing or missing bytes.
- **DS-6: the fingerprint is `h = SHA-256(the exact bytes received)`.** The client keeps that one byte string unchanged, hashes it, and parses the same bytes. It never re-encodes, and it never accepts a second round message in the same round (section 6).
- **DS-15: whether a client aborts never depends on its private sample.** Every check a client makes uses only public data: the bytes it received and its constants. The limits on the weights (10^6), the learning rate (1) and the local steps (10) exist for this rule. With them and a sample in `[0, 1]`, every value in all local steps is far below the largest float64 (the calculation is in section 9), so the update is always finite and the non-finite check of section 8 can never fire because of the sample. For the same reason a client does **not** check its weights between two local steps: they depend on its sample there, so an abort at that point would be the leak that this rule forbids. Without the limits a server could choose weights that overflow for some samples and not for others, and learn one bit from which clients abort.
- **DS-7: everything that influences what a client computes is either inside the round message or a constant of section 2.** There is no other channel for settings. Binding only the weights could be bypassed by sending every client the same weights and a learning rate of zero to the non-targets.

## 6. One round, step by step

**0. Start.** The server sends `ROUND_START(r)`. **DS-8: a client refuses a round number that is not greater than the last one it accepted.** The counter is kept in memory by the process and moves forward when `ROUND_START` is accepted, even if the round later aborts. A restarted client loses the counter; what protects it then is that its DH key is new, so `T` changes and old fingerprints no longer verify.

**1. Key agreement.** Each client `i` creates a new DH key pair and sends `KEY_ADVERT` with
`sig = Sign_i("secagg/kex/v1" ‖ r ‖ i ‖ pub_i)`.
The server answers with `KEY_LIST`. For each position `j` = 1..`n` the client requires: the entry's id is `j`; its round is `r`; `2 <= pub_j <= p-2`; and the signature verifies under roster key `j` over bytes **the client builds itself** from its own `r`, `j` and the received `pub_j`. Its own entry must be byte-identical to what it sent. Any failure: abort.
Each client computes the key-list hash `T = SHA-256("secagg/keys/v1" ‖ r ‖ 1 ‖ pub_1 ‖ 2 ‖ pub_2 ‖ ... ‖ n ‖ pub_n)`.

A subgroup check (`pub^((p-1)/2) mod p = 1`) is left out on purpose: clients are honest and every value is signed, and the check costs about 0.1 s per value in Python. The range check stays.

**2. Round message.** The server sends `ROUND_MSG`. The client computes `h` (DS-6), then parses and checks it (section 5). Any failure: abort.

**3. Defence B (if switched on).** Each client sends `FINGERPRINT` with
`sig = Sign_i("secagg/fp/v1" ‖ r ‖ i ‖ h_i ‖ T_i)`.
The server answers with `FINGERPRINT_LIST`. For each position `j` = 1..`n` the client requires: the entry's id is `j`; its round is `r`; its `h` equals the client's own `h`; its `T` equals the client's own `T`; and the signature verifies under roster key `j` over bytes **the client builds itself** from its own `r`, `h`, `T` and the position `j`, never from the received fields. Its own entry must be byte-identical to what it sent. Otherwise it aborts **and uploads nothing**. This step finishes before step 4 starts: after an upload it is too late.

*Why the position rule matters:* without it the server could send a client `n` copies of that client's own fingerprint. Every signature and value would match and the attack would pass with B on.

**4. Training and masking.** The client computes its update over all local steps (section 9), encodes it once (section 8) and masks it (section 7). With defence A switched on, the mask keys depend on `h`. It sends `MASKED_UPDATE`.

**5. Aggregation.** The server adds the `n` masked updates modulo 2^32 and sends the raw sum in `RESULT`. If any update is missing the round stops, unless the extension of section 12b is on.

**Client states (DS-13).** In each state exactly one message type is legal.

| State | Legal message | Then |
|---|---|---|
| `IDLE` | `ROUND_START` with a greater `r` | send `KEY_ADVERT`, go to `WAIT_KEY_LIST` |
| `WAIT_KEY_LIST` | `KEY_LIST` | check, compute `T`, go to `WAIT_ROUND_MSG` |
| `WAIT_ROUND_MSG` | `ROUND_MSG` | compute `h`, check. B on: send `FINGERPRINT`, go to `WAIT_FP_LIST`. B off: step 4, go to `WAIT_RESULT` |
| `WAIT_FP_LIST` | `FINGERPRINT_LIST` | check, step 4, go to `WAIT_RESULT` |
| `WAIT_RESULT` | `RESULT` | decode, go to `IDLE` |

While a round is running, any other message (a duplicate, an early one, a second `ROUND_MSG`, a `ROUND_START` in the middle of a round), any failed check and any timeout abort the round. In `IDLE` there is no round to abort: a `ROUND_START` with a round number that is not greater is refused with `ABORT`, and every other message is ignored. On abort the client erases its DH private key and mask keys, sends `ABORT`, uploads nothing, and returns to `IDLE`, where only a greater round number is accepted. DH private keys and mask keys are also erased at the end of every completed round.

**Defence switches.** Both default to on. They are set when the client is started, from its local configuration. All clients of a run must use the same setting; a mixed setting makes honest masks fail to cancel. The server has its own start-up setting that says whether to expect the fingerprint step. It never tells clients their switches.

## 7. Mask derivation and masking

For client `i` and every other client `j`, with `lo = min(i,j)`, `hi = max(i,j)`:

1. `s = DH(private_i, pub_j)`, 384 bytes.
2. `k = HKDF(input = s, no salt, info = "secagg/mask/v1" ‖ r ‖ lo ‖ hi ‖ flag ‖ [h_i], length 32)`.
   `flag` is 1 and `h_i` (32 bytes) is present when defence A is on; `flag` is 0 and `h_i` is absent when it is off.
3. `m_ij` = the first `4 × D` bytes of the AES-256-CTR keystream under `k` (encrypt zeros, counter block zero), read as `D` unsigned 32-bit big-endian integers.
4. `y_i = q_i + sum over j > i of m_ij - sum over j < i of m_ij`, all modulo 2^32. Exactly `n - 1` masks are required, one per other client; anything else is an error.

- **DS-9: every mask key is used for one vector in one round.** This holds because DH keys are new in every round and the round number is in `info`. Reusing a mask across rounds would reveal the difference of two updates.
- Both clients of a pair derive the same `k` only if they hold the same secret **and**, with defence A, the same fingerprint. Then `m_ij = m_ji` and the pair cancels in the sum.
- If only some clients upload, the server learns nothing: each uploaded vector still carries masks shared with the clients that did not upload.
- No salt: RFC 5869 allows it, and the input already has high entropy.
- The mask works like a one-time pad modulo 2^32, but with an AES keystream the hiding is computational, not perfect.
- **DS-10: the protocol is written from the primitives.** No mask generator, key schedule or aggregation code is taken from a federated learning framework.

## 8. Number encoding and the overflow bound

The update `u` is the change of the weights over all local steps (section 9), flattened in the order `W1, b1, W2, b2` (`D` float64 values). For one step it is `-learning_rate × gradient`.

- Encode: if any value of `u` is not finite, abort. Otherwise `q = round_half_even(clip(u, -C, C) × F)` with `|q| <= C × F = 2^28`.
- **DS-14: the only conversion path is float64, `rint`, `int64`, reduce modulo 2^32, `uint32`.** A direct cast from float to `uint32` turns negative values into 0.
- Decode a sum `S` in `[0, 2^32)`: if `S >= 2^31` subtract 2^32; divide by `F`.

The update is clipped and rounded **once per round**, after the last local step. More steps therefore add no rounding error of their own, but they can make the update larger. If a value passes `C`, the client sends `C` instead and the protected training differs from the unprotected one at that position. That is a loss of accuracy, not of secrecy, and the sum is still exact.

**Comparison with unprotected training.** Plain federated averaging uses the same number of local steps and does not clip. `run_training.py` checks every round alone: from the protected model before the round, one plain round must give the protected model after it, up to `0.5 / F` per weight (the largest rounding error of an average) and a tolerance of `10^-12` for the float64 rounding of the weights themselves, which is enough for weights up to a few thousand. This holds in every round without clipping, for any number of steps. The difference between the two final models is printed but is not the test, because two runs that start each round from slightly different weights drift apart, and faster with more steps. The script also prints the largest absolute value of an update next to `C`, so that clipping is visible; a round in which clipping changes the average by more than the bound fails the check. Both numbers are computed afterwards by the program that started the processes, from the sums and the built-in samples. No client writes or reports its update for this.

**Bound.** Each client clips its own values, so the bound depends neither on what the server sends nor on the number of local steps. For `n` clients `|sum of q| <= n × 2^28`, at most `7 × 2^28 = 1,879,048,192`, which is less than `2^31 = 2,147,483,648`. So the true sum always lies in the signed 32-bit range and decoding is exact. With 8 clients the sum could be exactly `2^31` and would decode with the wrong sign. That is why 7 is the limit (section 2); more clients need new constants. The rounding bound `0.5 / F` of an average does not depend on `n`.

Scaling by a power of two and rounding are exact in float64. The gradient itself comes from floating-point matrix products, so it is only guaranteed identical when the same code computes it. The numeric check therefore compares the sum with the encoded vectors `q_i` **that the clients actually used**, read through a test-only hook. That comparison is an **exact integer equality**.

## 9. Model and training step

`z1 = W1·x + b1`, `a1 = max(z1, 0)`, `z2 = W2·a1 + b2`, `p = softmax(z2)`, loss `= -log p[label]`.

Gradient: `d2 = p - onehot(label)`; `gW2 = d2·a1ᵀ`; `gb2 = d2`; `d1 = (W2ᵀ·d2)` where `z1 > 0` and 0 elsewhere; `gW1 = d1·xᵀ`; `gb1 = d1`. The ReLU derivative at exactly 0 is defined as 0.

**Local steps.** The round message gives the number of local steps `S`. The client repeats the gradient step on its own sample, and every step starts from the weights that the step before has left:

```
u = -lr × gradient(w)                         first step
u = u + (-lr × gradient(w + u))               each further step, S - 1 times
```

`w` is the vector of the weights in the round message, and `u` at the end is the change of the weights over all steps. The server adds the average of the updates to its model, as with one step (federated averaging). All clients of a round do the same number of steps.

- **One step gives exactly the bytes of the plain formula `-lr × gradient(w)`.** `u` is added up directly and not computed as `new weights - old weights`, because `(w + a) - w` is not always exactly `a` in float64. With `S = 1` the second line never runs. The round message does not change either: the field was there already, with the value 1.
- **Why there is a limit, and why 10.** The server chooses `S`. Without a limit it could ask for 2^32 - 1 steps and keep a client busy for hours, far beyond the time limits of section 2, and DS-15 could not be shown. Ten is enough to see the effect of several steps, and it leaves a very wide margin in the following calculation.
- **Every value stays finite (DS-15).** Let `M` be the largest absolute value of a weight before a step, with `M >= 10^6`. The sample is in `[0, 1]`, `lr <= 1`, and the absolute values of `d2 = p - onehot(label)` add up to at most 2. So `a1 <= 784M + M = 785M`, and no element of the gradient is above `785M`. One step therefore gives weights of at most `786M`. Before the tenth step this is `786^9 × 10^6`, about `10^32`. The largest value inside a step is in `z2`, at most `32 × M × 785M + M`, or twice that in the difference `z2 - max(z2)` of the softmax, which is then about `10^69`. The largest float64 is about `10^308`. By this calculation up to 51 steps would be safe. `params.py` holds the calculation as a function, `largest_training_value`, and checks the limit with it when it is loaded, next to the overflow bound of section 8, so nobody can raise a limit without noticing. A test with large weights alone would not show this, because real updates stay far below the worst case.

The gradient is written by hand in NumPy with float64, and a test compares it with finite differences. Each client holds one sample: a 28×28 image of a digit with values in `[0, 1]`, and its label (client `i` has the digit `i`), so the batch size is 1 and every local step uses the same sample. The built-in samples are drawn from a small bitmap font (`data.py`), so the project needs no download.

## 10. The attack (gradient suppression)

`attack.py` holds a malicious server. It picks a target client, called `target` here, because `t` is the threshold of section 12b and `T` the key-list hash.

- To `target` it sends the honest round message.
- To every other client it sends the same message with `W1 = 0` and `b1 = -1`. Then `z1 < 0` for every input, the hidden layer outputs zero, and `gW1`, `gb1` and `gW2` are exactly zero. `gb2` is not zero: the paper notes that the bias of the last layer cannot be suppressed.
- After aggregation, the sum over the positions of `W1`, `b1` and `W2` (the "attacked positions") equals the target's encoded update exactly, for every number of clients.

With the recovered update the server can rebuild the target's image: for a hidden unit `k` with non-zero `gb1[k]`, the input is `gW1[k, :] / gb1[k]`, because `gW1 = d1·xᵀ` and `gb1 = d1` (section 9). `reconstruct_input` does this.

**With several local steps** both facts still hold, for these reasons:

- *The other clients stay silent in every step.* Their first step leaves `W1 = 0` and `b1 = -1` unchanged, because those gradients are exactly zero. Only `b2` moves, and `b2` has no influence on `z1`. So the hidden layer is off in the next step as well, and so on.
- *The image can still be rebuilt.* The client has one sample, so step `s` adds `-lr × d1_s · xᵀ` to `W1` and `-lr × d1_s` to `b1`, with the same `x` each time. The quotient of the two sums is `x` again, for every hidden unit whose sum in `b1` is not zero. The server does not even need to know the number of steps. Two things limit this: the rounding of section 8, and clipping, which changes divisor and dividend by different factors. Neither shows in the built-in digits: their pixels are only 0 and 1, where the quotient is exact in both cases. The effect is therefore measured with a grey image as well.

This depends on the batch size of 1. With several samples per client the quotient would in general be a mixture of images. That would make this simple calculation harder; it is not a defence.

Second variant, used to test DS-7: the same weights to everyone, with the learning rate set to 0 for the non-targets. Their whole update is then zero, so the sum equals the target's update at **all** `D` positions. This is also true for several local steps.

**The number of local steps can be the only difference between the clients, and that is enough for an attack.** The server sends everyone the same weights, `W1 = 0`, `b1 = 1`, `W2 = 0` and `b2 = 0`, and the same learning rate, but asks the target for two or more steps and the others for one. In the first step `W2 = 0` gives `d1 = 0`, so nobody's `W1` and `b1` move; only `W2` and `b2` do. From the second step on `W2` is no longer zero, so the target's `W1` and `b1` change, and nobody else gets that far. The sum at the positions of `W1` and `b1` is then the target's update, exactly, and with the usual learning rate of 0.1 the image can be rebuilt as above. (With a rate of 1 the first step already fits the sample, and what follows rounds to zero.) This is a second example of what DS-7 is for: weights and learning rate can be identical, and the clients have still not trained on the same terms. Both defences react as they do to different weights, because the number is one of the bytes behind `h` (DS-6, DS-7): with A the masks between clients with different numbers do not cancel, with B every client aborts.

## 11. Defences and expected outcomes

The table is the acceptance test of the project. In every row all clients use the same switches, and dropout recovery is off (section 12b says what changes with it). Every row holds for each number of clients from 3 to 7 and for each target.

| Server | A | B | Expected result |
|---|---|---|---|
| Honest | any | any | Sum equals the true sum of the `n` encoded updates, exactly |
| Suppression attack | off | off | Sum at the attacked positions equals the target's update, exactly. The attack works |
| Suppression attack | **on** | off | All clients upload. The `n - 1` masks between the target and the others do not cancel. The sum is not the true sum and does not equal the target's update. No client notices |
| Suppression attack | off | **on** | Fingerprints differ. Every client aborts before uploading. The server receives no masked update |
| Suppression attack | on | on | Same as the row above, because B acts first |
| Learning-rate variant | off | off | Sum equals the target's update at all positions |
| Learning-rate variant | on / off | off / on | As the two single-defence rows above |
| Step-number attack (section 10): one step for the others, two or more for the target | off | off | Sum equals the target's update at the positions of `W1` and `b1`, exactly. The attack works |
| Step-number attack | **on** | off | All clients upload. The sum is not the true sum and does not equal the target's update. No client notices |
| Step-number attack | off | **on** | Every client aborts before uploading |
| Same rigged model for everyone (section 12d) | **on** | **on** | Every client uploads, the sum equals the true sum, and the server rebuilds the images of the clients that are alone in a bin. **Neither defence notices: a stated limit** (images: with one local step) |

Every row holds for each allowed number of local steps, except the images of the last row (section 12d); in the step-number attack this means 2 to 10 for the target. In the suppression attack and the learning-rate variant all clients receive the same number of steps, so that the attack differs from an honest round in one thing only. The scenarios of the demonstration use one step unless `--local-steps` gives another number; the web site shows rounds with one step. The step-number attack has no scenario: it shows the same thing as the learning-rate variant, a changed setting. The tests run it with a small server class of their own.

The single-defence rows are tested separately, since with both on B hides any fault in A.

**How this differs from the paper.** In section 7.1 the paper (Pasquini, Francati and Ateniese, ACM CCS 2022, arXiv 2111.07380) replaces the mask generator by a function of the shared secret and the parameters the client received. Here a SHA-256 fingerprint of the whole round message goes into the key derivation instead, which relies on the collision resistance of SHA-256 and covers the training settings as well as the weights. For the signature check the paper has clients send each other the parameters or their hash, signed, with public keys known in advance; this design is the same, with the round number and key-list hash added so a signature from another run cannot be reused. The paper calls these defences heuristic and says they do not stop all attacks. This project claims the same and no more.

## 12a. Extension: signed round messages and evidence

Defence B stops the attack, but it leaves the clients with nothing to show afterwards: a client that sees another fingerprint cannot prove to anyone that the **server** caused it. This extension adds that proof. It is optional and changes nothing in the rounds described above when it is off.

**The server gets a signing key** (RSA-3072, PSS, the same parameters as the clients). The clients hold its public key on their own disk, next to the roster (DS-5).

**The server signs every round message.** It appends to the `ROUND_MSG` body a signature over

```
"secagg/model/v1" ‖ r (8) ‖ T (32) ‖ h (32)
```

where `h` is the fingerprint of the round message it sends to that client and `T` is the hash of the key list of the round (section 6, step 1). A client with the extension on aborts unless this signature verifies with its own `h` and `T`. `T` is in the signed bytes because it holds a fresh Diffie-Hellman value of every client: it ties the signature to this one run of this one round.

**Each client passes the server's signature on.** Its `FINGERPRINT` body becomes the 457 bytes of section 6 followed by the server's signature it received (384 bytes), 841 bytes in all. The server relays them as before.

**A client that sees a different fingerprint keeps evidence.** Before it checks the fingerprint list (and aborts), it looks at every other entry `j`. If the entry has the right round and position, the same `T`, a **different** `h`, a valid signature of client `j` and a valid signature of the server on that `h`, the client stores an evidence record:

| Field | Bytes |
|---|---|
| magic `SECAGG-EV-v1` | 12 |
| round number `r` | 8 |
| key-list hash `T` | 32 |
| statement 1: client id, `h`, client signature, server signature | 1 + 32 + 384 + 384 |
| statement 2: the same four fields for the other client | 801 |

1,654 bytes in all, for every number of clients, because a record always names two of them. Both ids must be in the roster of whoever checks it. A record is checked with the roster and `server.pub` of the run that made it: a new set-up (for another number of clients, for example) makes all client keys new, and an old record then no longer verifies. A set-up without `--server-key` leaves an existing server key in place; it stays valid, and it differs from the new client keys like any other independently generated key. Whoever wants to keep a record keeps these two files with it. Anyone who has the roster and the server's public key can check it without talking to anybody: two clients each signed which round message they received in the same round with the same key list, the two fingerprints differ, and the server signed both. An honest server signs one round message per round, so the record shows that the server sent different round messages.

Rules:

- **DS-16: evidence is never needed for privacy.** Whether a client uploads is decided by defence B alone, exactly as before. Finding evidence, or failing to find it, changes no decision. The evidence check uses only public data (DS-15).
- **DS-17: a record needs all four signatures.** The two client signatures matter: without them, somebody who replays an old key list to a restarted honest server could collect two server signatures for the same `r` and `T`. No honest client signs a fingerprint in such a replayed run.

Limits, stated plainly:

- The evidence is **best effort**. A server that withholds or damages the fingerprint list, or gives the clients different key lists, is still stopped by defence B (nobody uploads), but leaves no record.
- The record convinces a third party only under the threat model of section 1 (honest clients). Two clients that work together against an honest server that reuses round numbers after a restart could build a false record. A real deployment would make the server keep its round counter on disk.
- The record names two clients and reveals the fingerprints of their round messages, nothing about their samples.

## 12b. Extension: dropout recovery with secret sharing

In the rounds described so far, one missing client ends the round: its pairwise masks stay in the sum and nobody can remove them. This extension lets a round finish when some clients disappear after the fingerprint step: up to two of five, and in general up to `n - t`. It follows the protocol of Bonawitz et al. (ACM CCS 2017): every client shares its secrets among all clients, and the survivors help the server to remove exactly the masks that are in the way. It is optional (`recovery`, off by default) and changes nothing in the rounds above when it is off. All clients and the server of a run must use the same setting.

In the code the threshold is always `cohort.threshold`. A parameter or variable named `t` holds the key-list hash `T`, as before.

**Threshold. DS-29: `t = max(3, floor(n / 2) + 1)`.** Any `t` shares rebuild a secret, `t - 1` reveal nothing. A round completes with `t` to `n` uploads. For five clients `t` is 3. The rule has two parts:

- *More than half of the clients, `2t > n`.* The argument of DS-21 needs this.
- *Never fewer than three.* The server obtains the sum over the clients that `t` of them have signed for, so `t` is the smallest crowd that it can choose. For three clients a plain majority would be only two, and the server could obtain the sum of two updates.

| `n` | More than half | `t` | May be missing, `n - t` | Signatures needed for two different lists, `2t` |
|---|---|---|---|---|
| 3 | 2, too few | 3 | 0 | 6 of 3 clients: impossible |
| 4 | 3 | 3 | 1 | 6 of 4: impossible |
| 5 | 3 | 3 | 2 | 6 of 5: impossible |
| 6 | 4 | 4 | 2 | 8 of 6: impossible |
| 7 | 4 | 4 | 3 | 8 of 7: impossible |

With three clients nobody may be missing, so recovery could never help. It would only add its messages to every round. The clients, the server and the scripts therefore refuse recovery with three clients, the scripts before they ask for a password.

### What is added to a round

**Two Diffie-Hellman key pairs per client and round.** The *mask key* `(x_i, pub_i)` is the key of section 6. The *channel key* `(c_i, cpub_i)` is new and protects the shares in transit. The key advert becomes

```
KEY_ADVERT  = r (8) ‖ i (1) ‖ pub_i (384) ‖ cpub_i (384) ‖ signature (384)          1,161 bytes
signature over  "secagg/kex2/v1" ‖ r ‖ i ‖ pub_i ‖ cpub_i
T = SHA-256("secagg/keys2/v1" ‖ r ‖ 1 ‖ pub_1 ‖ cpub_1 ‖ ... ‖ n ‖ pub_n ‖ cpub_n)
```

The checks of section 6, step 1 apply to both public values. The labels differ from the ones without recovery, so a signature from one mode never verifies in the other.

- **DS-18: the channel key is never used for a mask, and the mask key never for the channel.** The mask key of a client that drops out is rebuilt by the server (below). If the same key also protected the channel, the server could then read every share that this client received.

**A self mask.** Each client draws a random 32-byte seed `b_i` in every round and adds a second mask that only it can compute:

```
kb_i   = HKDF(input = b_i, no salt, info = "secagg/self/v1" ‖ r ‖ i, length 32)
self_i = keystream of AES-256-CTR under kb_i, as in section 7 step 3
y_i    = q_i + self_i + (pairwise masks of section 7)            modulo 2^32
```

The self mask is what keeps a late upload private. Without it, a server that declares client `j` missing, gets `x_j` rebuilt and then receives `y_j` after all could strip every pairwise mask from `y_j` and read the update.

**Shares.** Each client splits two secrets with Shamir's scheme over the integers modulo `q = (p - 1) / 2`, which is prime: its mask exponent `x_i mod q` and its seed `b_i` read as an integer. For each secret it draws a polynomial of degree `t - 1` with random coefficients below `q` and the secret as constant term; the share for client `j` is the value at `j`, 384 bytes. The coefficients other than the secret are uniform in `0 .. q-1`, zero included, and independent for the two secrets. A share that is not below `q` is rejected, by a client and by the server. Reducing `x_i` modulo `q` loses nothing: the generator 2 has order `q` (`2^q mod p = 1`, checked by a test), so `2^(x mod q) = 2^x`.

**The shares travel encrypted, through the server.** For the share pair from `i` to `j`:

```
ck_ij  = HKDF(input = DH(c_i, cpub_j), no salt, info = "secagg/share/v1" ‖ r ‖ i ‖ j, length 32)
entry  = nonce (12, random) ‖ AES-256-GCM(ck_ij, nonce, share of x_i ‖ share of b_i,
                                          associated data = "secagg/share/v1" ‖ r ‖ i ‖ j ‖ T)
```

796 bytes: 12 + 768 + 16. This is the one place where the protocol encrypts data in a round, and it is hybrid encryption in the usual sense: Diffie-Hellman agrees on the key, AES-GCM encrypts and authenticates.

- **DS-19: one channel key encrypts one message.** The sender and the receiver are in the key derivation in this order, so the two directions of a pair have different keys, and the key is new in every round because the channel keys are.
- The associated data names the round, both ends and `T`, so the server cannot move an entry to another round, another pair or another run. A changed entry fails the tag check and the receiver aborts.
- Each client keeps its own two shares in memory.

### The round with recovery on

The sizes in this table are for five clients; section 4 has the formulas and the other sizes.

| Step | Message | Body |
|---|---|---|
| 1 | `KEY_ADVERT`, `KEY_LIST` | as above; the list holds `n` adverts |
| 1b | `SHARES` (type 10), client to server | `r`, `i`, `n - 1` entries in the order of the receiver ids, without `i`: 3,193 bytes |
| 1b | `SHARE_LIST` (11), server to client `j` | `r`, `n - 1` entries in the order of the sender ids, without `j`: 3,192 bytes. Sent together with `ROUND_MSG` |
| 2, 3 | `ROUND_MSG`, `FINGERPRINT`, `FINGERPRINT_LIST` | unchanged; **all `n`** are still required |
| 4 | `MASKED_UPDATE` | unchanged in form; the self mask is in it |
| 5 | `SURVIVORS` (12), server to each survivor | `r`, `n` flag bytes, 1 = the update of that client arrived: 13 bytes |
| 5 | `SURVIVOR_SIG` (13), client to server | `r`, `i`, the `n` flags, signature: 398 bytes. Signature over `"secagg/alive/v1" ‖ r ‖ T ‖ flags` |
| 6 | `UNMASK_REQUEST` (14), server to survivor | `r`, the `n` flags, `n` signature slots of 384 bytes in the order of the ids, zeros where there is none: 1,933 bytes |
| 6 | `UNMASK_SHARES` (15), client to server | `r`, `i`, `n` shares of 384 bytes in the order of the ids: 1,929 bytes |
| 7 | `RESULT` | unchanged in form; it is the sum over the survivors |

**Client states with recovery on (DS-13).** In each state exactly one message type is legal. An `ABORT` from the server is accepted in every state of a running round: the client erases its round secrets and returns to `IDLE` without answering, because the server already knows.

| State | Legal message | Then |
|---|---|---|
| `IDLE` | `ROUND_START` with a greater `r` | send `KEY_ADVERT` (two keys), go to `WAIT_KEY_LIST` |
| `WAIT_KEY_LIST` | `KEY_LIST` | check, compute `T`, send `SHARES`, go to `WAIT_SHARE_LIST` |
| `WAIT_SHARE_LIST` | `SHARE_LIST` | open all `n - 1` entries or abort, go to `WAIT_ROUND_MSG` |
| `WAIT_ROUND_MSG`, `WAIT_FP_LIST` | as in section 6 | after the upload go to `WAIT_SURVIVORS` |
| `WAIT_SURVIVORS` | `SURVIVORS` | check, sign once, go to `WAIT_UNMASK_REQUEST` |
| `WAIT_UNMASK_REQUEST` | `UNMASK_REQUEST` | check, release once, erase the shares, go to `WAIT_RESULT` |
| `WAIT_RESULT` | `RESULT` | decode, go to `IDLE` |

A second `SURVIVORS` or a second request, a request without a list before it, a `RESULT` in the place of a list, the client's own flag 0 and any failed check all abort the round, and the client signs or releases nothing more.

- **DS-24: a client sends no fingerprint and no update before all `n - 1` share entries have decrypted.** A tag that verifies proves that the sender holds the same `T`, so after this step all `n` clients are known to agree on the key list, and with it on their number, also with defence B off. It also defeats a replay of old adverts to a restarted client: the server may know an old mask exponent from an earlier recovery, but never an old channel key.

**Who may be missing, and when.** Steps 1 to 3 need all `n` clients, as before. From step 4 on, the server goes on when at least `t` clients have answered and the others have closed their connection or let the time limit pass. With fewer than `t` it aborts. A client whose update arrived stays in the sum even if it then disappears: its seed is rebuilt from the shares of the others.

**The survivor list is frozen when `SURVIVORS` is sent.** An update that arrives later is discarded. The server sends `ABORT(r)` to every connected client that is not in the list; that client erases its secrets and returns to `IDLE`, so it can take part in the next round. From step 4 on, an `ABORT` from a client counts as that client disappearing, not as the end of the round.

**Time limits.** The server uses one deadline of 10 s for each step, as in section 2. A client waits 30 s for `SURVIVORS`, `UNMASK_REQUEST` and `RESULT`, because the server may first have to wait for a client that is silent. All other limits are as in section 2.

**Step 5, the survivor list.** A client accepts `SURVIVORS` only if its own flag is 1, every flag is 0 or 1, and at least `t` flags are 1. It signs the list and sends `SURVIVOR_SIG`.

**Step 6, release of shares.** A client accepts `UNMASK_REQUEST` only if the flags are byte-identical to the ones it signed, its own slot holds exactly the signature it sent, and at least `t` slots hold a signature that verifies under the roster key of that position over bytes the client builds itself from its own `r`, `T` and flags. A slot that is neither all zeros nor a valid signature is an error, and so is a signature in the slot of a client whose flag is 0: an honest client never signs a list that leaves it out. Then it sends, for each client `j`: its share of `b_j` if the flag of `j` is 1, its share of `x_j` if the flag is 0.

- **DS-20: for each client, a share holder releases the share of the seed or the share of the mask key, never both,** and it answers one request per round (DS-13).
- **DS-21: shares are released only for a survivor list that `t` clients signed.** A client signs one list per round and key list: the signature covers `T`, a restarted client has new keys and so a new `T`, and shares open only under the `T` they were sealed with. Two different lists under one `T` would need `2t` signatures from `n` clients, and `2t > n` for every allowed `n` (DS-29). So every client that releases shares releases them for the same list.

*Why the signatures are needed even with honest clients.* Without them the server could show different lists to different clients. Even then `2t > n` keeps it from collecting both secrets of one client, because each holder gives only one of the two. But it could make the crowd smaller than `t`. With five clients it could collect the seeds of two clients and the mask keys of the other three, and so the sum of only two updates. A search over all possible lists gives two for seven clients as well, and three for four and for six clients. With DS-21 the list is the same for everybody and has at least `t` members, for every `n`, so nothing depends on such a count.

**Step 7, the server removes the masks.** With the survivor set `U`:

1. For each `i` in `U`: rebuild `b_i` from the shares, derive `self_i` and subtract it.
2. For each `j` not in `U`: rebuild `x_j`, and for each `i` in `U` compute `DH = pub_i ^ x_j mod p`, the mask key of the pair (section 7, with the server's own fingerprint of the round message when defence A is on) and the mask `m_ij`. Client `i` added it if `i < j` and subtracted it otherwise; the server does the opposite.
   The Diffie-Hellman value is encoded as 384 bytes and a rebuilt seed as 32 bytes, big-endian and left-padded with zeros, exactly as the clients hold them. A shorter encoding would change the derived key in about one case in 256 and leave a mask in the sum.
3. What remains is the sum of the updates of `U`. The server sends it in `RESULT`. A client decodes it and, like the server, divides by the number of survivors it signed for.

- **DS-22: the server checks what it rebuilds.** It interpolates from `t` shares and requires every further share to lie on the same polynomial; a rebuilt seed must be below `2^256`; a rebuilt mask key must give the signed public value (`2^x mod p = pub_j`). Any failure aborts the round. This costs nothing in privacy and turns most damaged shares into a clean abort. Not all: when exactly `t` clients answer there is no further share to compare, and a damaged seed share can then give another seed below `2^256` and a wrong sum. Nothing is disclosed by that, and a correct result is not a goal of this protocol (section 1).
- **DS-23: what recovery changes for the defences.** Defence B is unchanged: the fingerprint step still needs all `n` clients. Defence A now covers disagreement **among the survivors**: masks between two survivors who received different round messages do not cancel, and the server cannot remove them, because the mask keys of survivors are never released. A client that is declared missing no longer disturbs the sum, whatever it received. So with defence A alone the server can give one round message to `t` clients or more and another to the rest, declare the rest missing, and obtain the correct sum of the first group; no single update is exposed by that.

On an abort and at the end of a round a client also erases its seed, its channel key, the channel keys it derived and every share it holds.

### What the server can and cannot do with it

- It learns the sum over a set of at least `t` clients that every releasing client signed for. It chooses that set: it can ignore uploads and so shrink the crowd to `t`. **The smallest sum it can obtain from one round is the sum of `t` updates:** three with four or five clients, four with six or seven. With both defences off, the suppression attack of section 10 still works inside that sum, as it does without recovery.
- It cannot obtain both secrets of a client (DS-20, DS-21), so it cannot unmask a single upload of a round.
- Declaring a client missing while holding its upload gains nothing: the pairwise masks of that upload become known to the server, the self mask does not.
- It can stop the round at any step, as before.

Limits, stated plainly:

- **The guarantee is for one round, and recovery makes that limit serious** (a change of the number of clients does too, section 2). Section 1 already excludes a server that compares the sums of several rounds, but without recovery every sum covers the whole cohort, and repeating a model gives nothing new as long as the number of clients stays the same (section 2). With recovery the server can repeat a round message with a new round number, declare one client missing in the second round, and subtract the two sums: the difference is that client's update, exactly, because a client here trains on the same sample in every round. Neither defence sees anything wrong, since everybody received the same message in each round. A check on the client cannot close this (a model that differs in one weight gives nearly the same update, and refusing a changed survivor list would remove the purpose of recovery). This is why recovery is off by default. It is the known cost of dropout tolerance in this family of protocols; fresh data in every round or noise added by the clients would be needed against it, and neither is built here. A test shows the subtraction.
- The threat model is still that of section 1: honest clients. DS-21 counts on every client signing one list only. A client that works with the server can sign two, so two lists need `2t` signatures from `n + c` signers when `c` clients help, and `c = 2t - n` is enough to collect both secrets of one client: one of five or seven clients, two of four or six. The original protocol also tolerates clients that work with the server and needs a higher threshold for that; this is not claimed here.
- A client that disappears before its fingerprint is in still ends the round.
- The extension adds three exchanges (shares, survivor list, unmasking) and about 13 kB per client to every round with five clients, also when nobody is missing (measured: 12,962 bytes of message bodies, sent and received together). The amount grows with `n`: by the sizes of section 4 it is 10,215 bytes with four clients and 18,456 with seven.
- The result is not verifiable, as before: a wrong share or a false sum is not the concern of this protocol, only disclosure is.

## 12c. Extension: a web site for the demonstration

The site has two pages and a documentation. The first page explains the project. The second one is the simulation: the user picks a scenario and a client to attack, and watches the messages of the round, what each client sends, whether the pair masks cancel, and what the server can read from the sum. It always shows five clients; other numbers are for `run_demo.py` and `run_training.py`. Everything on it can be used with the keyboard alone. The drawing has three layouts, for wide screens, tablets and phones. `scripts/run_web.py` serves the site on this computer, and `scripts/build_site.py` writes it as plain files for the public site. It is a tool for looking, like the round view, and not part of the protocol: no protocol module knows about it, and it adds no library.

**What is shown is real.** Every round on the site is a round of the real clients and the real server through `run_round`: a new one for every request on this computer, a recorded one on the public site (DS-27). The picture of a client is its training sample. The picture of an upload is the first 784 numbers of the masked update that the server received. The picture on the server's side is the result of the attack's own reconstruction, also when a defence has made it useless. The verdict comes from the same function as that of `run_demo.py`.

**DS-25: the site has no access to stored keys.** The round runs in one process with signing keys made in memory for that run, so it needs no key file and no password, and no password is ever typed into a browser. Real processes with stored keys remain the job of `run_demo.py`. No key, mask or shared secret is part of an answer to the page. The answers do contain the sample pictures, which the masks are there to hide: they are the built-in digits, shown for the demonstration.

**DS-26: the web server is local and has no other function.**

- It listens on 127.0.0.1 only. There is no option for another address.
- It answers only requests whose `Host` is its own address, so that a web site cannot reach it through a name that it points to 127.0.0.1 (DNS rebinding). A request that the browser marks as coming from another site is refused.
- It knows a fixed list of paths, one for each file of the built pages, listed once at the start, and one for each round (a scenario with an attacked client). It never turns a path of a request into a file name. It accepts GET only and reads no parameters.
- One round runs at a time.
- The pages load nothing from the internet, not even their typeface, and a content security policy forbids every other origin. On the first page and the simulation it also forbids inline scripts; each loads two script files, one for the theme and its own. A page of the documentation has a few small ones from its theme, so its policy names the SHA-256 hash of each and allows no other; the search there may run WebAssembly.

**DS-27: the public site is a recording.** It consists of plain files, and no program of this project runs behind it. So there is nothing on it to attack that could reach a key, and nothing that a visitor sends is processed.

- `build_site.py` runs every scenario once for every possible target (67 rounds), with keys made in memory and forgotten at the end, and writes each answer to a file. The pages ask for the same names in both places, so the pages and their scripts are identical.
- It writes no site if one of the rounds does not end as the design predicts.
- The simulation says that the rounds are recordings, and from which day. A visitor who wants new rounds runs the program.
- The site is built from the public repository after every change of its main branch, so it always shows the present code.
- A static host sends no headers of its own choice. The pages therefore carry the content security policy themselves as well.

**How the site is built.** The pages are an Astro project in `web/`. Astro is a tool of the build only: it writes plain files to `web/dist/`, and no framework runs in the browser. The documentation uses the theme Starlight, and its reference pages are made from `docs/*.md` at every build, so these files stay the only source. The formulas become HTML and MathML during the build, and their fonts are files of the site. `run_web.py` and `build_site.py` use the finished files and stop with a message if there are none. The addresses `/` and `/simulation.html` are fixed, because links lead there.

**One look for all pages.** `shared.css` holds the colours of the light and the dark theme, the typeface, the bar at the top and the line of links at the end. The home page, the simulation and the documentation use the same bar with the same links, so nothing moves from one page to the next; only the documentation adds its search and its sidebar. One button in the bar switches between light and dark. `theme.js`, the same small file on every page, sets the theme before anything is drawn. It follows the setting of the system until the button is pressed. The choice is the only thing that the site stores, in the browser of the reader, and it is never sent anywhere.

**How the simulation is built.** Small script files without a framework: `dom.js` (helpers), `rounds.js` (asks for rounds), `round.js` (one round and how far the reader has come), `stage.js` (the picture) and `simulation.js` (controls and words). The first page has its own `home.js` and uses the same picture. The picture is always computed from the round and the position alone, so every step can be reached from every other one, forwards and backwards. Movements only decorate a step: stopping one, or switching movement off in the system settings, never changes what is shown in the end. While the controls name another scenario than the picture, the picture is dimmed and locked. The icons are copies from the open-source set Lucide, stored in `icons.svg` (the arrow of the documentation in `arrow-up-right.svg`) with their licence beside them. The typeface is a file of the site as well. The logo, the colours and their meaning are described in [docs/brand/README.md](brand/README.md).

It uses no TLS and no login: whoever can use this computer's loopback address can see the demonstration, which holds no secret.

## 12d. Extension: the same rigged model for everyone, a limit of both defences

Both defences compare what the clients received. A server that sends every client **the same** malicious model leaves nothing to compare: every fingerprint agrees, every pair of masks cancels, and the round completes with both defences on. This section builds such an attack, so that the limit stated in section 1 and in `security.md` is shown and measured, not only claimed. It changes nothing in the protocol, the clients or the honest server. No new rule of the protocol is added; the result is a stated limit.

It follows the "imprint" layer of Fowl, Geiping, Czaja, Goldblum and Goldstein, "Robbing the Fed: Directly Obtaining Private Data in Federated Learning with Modified Models", ICLR 2022 (arXiv 2110.13057). That paper reads single training samples out of an update that sums over many samples. Here the sum is over clients, each with one sample, so the same idea reads single clients out of the sum that secure aggregation produces.

**The idea.** For one sample `x`, one training step gives `gW1[k, :] = d1[k] · x` and `gb1[k] = d1[k]` (section 9). The server makes every hidden unit compute **the same number** `m = w · x`, a random projection of the image, and gives the units thresholds `c_0 < c_1 < ... < c_31`: unit `k` is active exactly when `m > c_k`. A client whose `m` lies in `(c_j, c_{j+1}]` activates the units `0` to `j` and no other; a tie `m = c_k` leaves unit `k` off, because the ReLU is 0 there (section 9). The second layer is chosen so that every active unit of one client gets the same `d1`, whatever its position. Then, in the sum over all clients, the difference of the rows `j` and `j + 1` contains only the clients whose `m` lies in that interval, the *bin* `j`:

```
gW1[j] - gW1[j+1] = sum over clients i in bin j of g_i · x_i
gb1[j] - gb1[j+1] = sum over clients i in bin j of g_i
```

and the top unit alone is the bin above `c_31`. If exactly one client is in a bin, the quotient of the two lines is its image `x_i`, exactly up to the rounding of section 8. The server reads the update as the sum divided by `-lr`, as in section 10.

**The rigged model.** All four arrays are the same for every client; the server sends it in the honest round message, with the honest learning rate of 0.1 and the honest number of steps.

- `W1`: every row is the same vector `w = r / sqrt(0.25 × 784)`, where `r = numpy.random.default_rng(SAME_MODEL_SEED).standard_normal(784)` and `SAME_MODEL_SEED = 0`. (The older `numpy.random.RandomState(0)` gives other numbers and other bins.) For an image with about a quarter of its pixels inked, `w · x` is then roughly standard normal. This is the server's assumption about the data in general, not knowledge of any sample: the digits of the clients 1 to 7 have between 20 and 35 % ink.
- `b1[k] = -c_k`, where `c_k = statistics.NormalDist().inv_cdf((k + 1) / 33)` is the `(k + 1) / 33` quantile of the standard normal distribution, `k = 0 .. 31`. The 32 units thus cut the expected range of `m` into 33 bins of equal probability. A client in the bin below `c_0` activates no unit, so nothing of its image reaches the sum (its `b2` part does, as in section 10).
- `W2`: every column is the same vector `v = (-1, -7/9, ..., 7/9, 1)`, ten numbers evenly spaced; `b2 = 0`. Then `d1[k] = v · (p - onehot(label))` for every active unit `k`, the same number for all of them (section 9). The training does nothing useful; this model is not for learning.

The seed is fixed and published, so the model does not depend on any client and a run can be repeated. A real attacker would choose it freely; the tests therefore also measure the attack over 200 seeds.

**Why a random projection and not the mean brightness.** The paper's simplest measure is the mean brightness. Among the built-in digits, 2, 3 and 4 have exactly the same number of inked pixels (224), so with that measure they always fall into one bin. A random direction separates two different images with probability 1; whether they fall into different *bins* depends on the bins.

**What the server learns.**

- The image, and with it the update, of every client that is alone in a bin above `c_0`. From the image `x` and the bin's `g` the server obtains the label (`v[label] = v · p(x) - g`, with `p` from the rigged model) and so can compute the client's whole update; measured during the design, the encoded updates of the clients 1, 2 and 4 of five were recomputed bit for bit. Images: at most 32 images (the bins 0 to 30 and the top bin), and never more than `n`. It does not learn which client holds which image: the sum carries no names. In the demonstration the rebuilt images are compared with the real ones to measure the attack.
- Two or more clients in one bin give a weighted mixture of their images, which the server cannot separate. The weights can have opposite signs. A client below `c_0` leaves nothing. So does, in principle, a client whose `g = v · (p - onehot(label))` rounds to zero in the encoding (`|0.1 × g| × 2^24 <= 0.5`): for the labels 5, 6 and 7, `g` changes sign inside the range of `m`. It did not happen in any measured case: the smallest encoded value of `0.1 × g` over the 1,333 cases of a client above `c_0` (200 seeds, seven clients) was 18,167.
- With more clients, collisions become more likely. Measured during the design, with one local step, seeds 0 to 199 and the clients 1 to `n`: all clients were alone in a bin above `c_0` for 157 of 200 seeds with three clients, 99 with five and 56 with seven; on average 2.6 of 3, 3.9 of 5 and 5.0 of 7 images were rebuilt exactly. With the fixed seed 0, clients 3 and 5 share a bin, so three of five images are rebuilt, and five of seven. Every exactly rebuilt image had a largest pixel error of 0.0 after a real round with masks, encoding and both defences.
- No upload comes near the clip of section 8: the largest value of a single update over these 200 seeds and seven clients was 0.55 with one step; with seed 0 it is 0.29 with one step and 0.86 with ten.

**With several local steps** the rows of `W1` of the active units move together and the inactive ones stay, so the bins change during the training of a client. The design makes no claim for more than one step. The tests measure it (with seed 0 the same images were rebuilt with 10 steps as with one) and the result is reported as measured.

**Why the defences do not see it.** Every client receives the same bytes, so `h` is the same for all (defence A derives the same keys, the masks cancel) and the signed fingerprints agree (defence B lets every client upload). Signed round messages leave no evidence, because the server signs only one message. Dropout recovery changes nothing either. The sum that the server receives is the true sum of the clients' updates, exactly as in an honest round.

**What would stop it, and is not built.** A client could inspect the model before it trains, for example refuse identical rows in `W1` or identical columns in `W2`. Such checks are heuristics of their own. None was built or tested here, so nothing is claimed about how well they would work. Noise added by the clients (differential privacy), or many samples per client, reduce what one bin reveals. The paper discusses these. This project builds none of them: section 1 restricts the defences to model inconsistency, and this extension shows what that restriction means.

**Bins without a client.** Every client adds the same rounded value of `d1` to all of its active units, so in a bin that no client reached the two rows differ by exactly zero. The server leaves those bins out; it needs no tolerance. This relies on identical rows giving bit for bit identical results in the products `W1 @ x` and `W2.T @ d2`, which IEEE arithmetic does not promise for every matrix library; a test checks it on the machine that runs the tests. The measures `m` of the digits spread a little more than assumed (variance between 0.82 and 1.39), so the bins are not exactly equally likely; no claim depends on that.

**How it is used.** The attack is the server `SameModelServer` with the attack name `same_model`; only `round_message_for` differs from the honest server, and it returns the same message for every client. The scenario `same-model` runs it with both defences on, for every number of clients from 3 to 7. Its target does not change the attack: it names the client whose rebuilt image the demonstration and the web site show. The scenario's expected result is: the round completes with `n` uploads, the sum equals the true sum, and the server rebuilds exactly the images of the clients that are alone in a bin above `c_0`, each with a largest pixel error of at most 0.01, and no image of any other client (a client whose encoded `0.1 × g` is zero counts as not alone, and is left out when deciding who is alone). Which clients are alone is computed from the clients' own measures `w · x_i`, which the demonstration knows and the server does not. With more than one local step only the first three parts are expected; the rebuilt images are reported as measured. On the web site, which shows five clients, the server's picture is the image of the target's bin: with seed 0 the targets 3 and 5 see a mixture of both images, and the text says how many of the five images were rebuilt.

## 12. Code layout

```
src/secagg/
  params.py     constants of section 2
  cohort.py     Cohort: the clients of a run, their number and the threshold   (sections 2 and 12b)
  errors.py     the error types
  group15.py    the RFC 3526 prime
  keystore.py   save_key_file, load_key_file                      (section 3)
  identity.py   generate_signing_key(s), sign, verify, Roster     (section 3)
  kex.py        new_dh_key, make_advert, check_key_list, shared_secret, key_list_hash   (section 6.1)
  masks.py      derive_key, derive_mask_key, mask_vector, apply_masks   (section 7)
  encoding.py   encode_update, decode_sum                         (section 8)
  roundmsg.py   RoundMessage, encode, parse, fingerprint          (section 5)
  model.py      init_weights, gradient, flatten, unflatten        (section 9)
  wire.py       send_frame, recv_frame, message types             (section 4)
  fingerprints.py  make_fingerprint, check_fingerprint_list       (section 6.3, defence B)
  data.py       digit_image, default_sample                       (section 9)
  client.py     the client state machine                          (section 6)
  server.py     the honest server                                 (section 6)
  attack.py     the malicious servers, recover_target_update, reconstruct_input,
                same_model_weights, rebuild_images   (sections 10, 12b and 12d)
  shamir.py     split, combine: secret sharing modulo q           (section 12b)
  recovery.py   dropout recovery: advert, shares, survivor list, unmasking   (section 12b)
  local.py      run_round: a whole round in one process           (DS-11)
  enrol.py      create_keys, load_identity: keys on disk          (section 3)
  net.py        serve, run_client: the state machines over TCP    (sections 4 and 6)
  scenarios.py  the scenarios of the demonstration as data        (sections 11 to 12b)
  processes.py  the real processes, one per party: start, watch, stop
  handover.py   the lines and files the processes report with
  results.py    the numeric check of a scenario and the expected results   (section 11)
  demo.py       run_scenario, run_training: with real processes   (section 11)
  cli.py        exit status and error messages of the scripts
  training.py   several rounds, compared with unprotected averaging
  evidence.py   signed round messages and evidence records           (section 12a)
  trace.py      the message flow of one round as a table and a picture
  replay.py     one round as plain data for the web page           (section 12c)
  site.py       the files and the rounds of the web site, and its recording   (section 12c)
  webserver.py  the local web server   (section 12c)
web/            the pages of the web site and the documentation, an Astro project   (section 12c)
scripts/        setup_keys.py, run_server.py, run_client.py, run_demo.py,
                run_training.py, verify_evidence.py, show_round.py, run_web.py,
                build_site.py
tests/          one test file per module, plus test_rounds.py for section 11,
                test_recovery_rounds.py and test_recovery_net.py for section 12b;
                test_recovery_independent.py, written from this document alone (for the
                number of clients it only gains the arguments that the interfaces now require);
                test_fuzz.py, seeded random and mutated bytes against every parser
                and both state machines (the never-raise contract);
                test_net_hostile.py, a hostile byte stream against the socket framing;
                test_local_steps.py for several local steps, in all parts together;
                test_cohort.py for 3 to 7 clients, in all parts together;
                test_same_model.py for section 12d;
                test_properties.py, randomized correctness of the crypto core
```

The exact interface of the round modules is in [interfaces.md](interfaces.md).

**DS-11: the protocol logic is separate from the sockets.** Client and server are state machines that take a message and return messages, so a whole round can be tested in one process as well as with real processes.

## 13. Tests

Normal operation: every module alone; an honest round in memory and over sockets; exact sum equality.

Invalid and adversarial inputs, each expected to end in a clean abort or error. The two state machines promise never to raise from `handle`; `test_fuzz.py` holds them to it by corrupting a message in the middle of a real round, in every state. **A negative test must fail for the reason it names:** a bad value is wrapped in an otherwise valid message with a valid signature, so the check under test is the one that rejects it.

| Area | Cases |
|---|---|
| Key file | wrong password; one changed byte in each field; file loaded as another client; low iteration count; key that does not match the roster |
| Key agreement | forged signature; signature by a key not in the roster; advert from another round; public value 0, 1, `p-1`, `p`, each validly signed; duplicated entry; entries in the wrong order; own entry changed |
| Round message | wrong length; wrong magic; wrong round; changed participant list; non-finite weight; a weight above the limit; learning rate out of range; weights at the limit give a finite update for every sample; changing any single field changes `h` |
| Local steps | a one-step round message has the bytes and the fingerprint recorded before the extension, and a one-step update the bytes of `-lr × gradient(w)`; several steps equal a reference loop written in the test, exactly after encoding, and **differ from one step**; the encoded update that a client uploads in a real round equals that loop, so a client that ignores the number fails; the same for the plain round; in each of the four places that check the limit (`parse`, `run_server.py`, `run_scenario`, `run_training`) 1 and 10 are accepted and 0 and 11 refused, and `parse` refuses 2^32 - 1; `largest_training_value` is below the largest float64 for 51 steps and above it for 52; suppressed clients stay at exactly zero over all steps; all messages of both attacks carry the chosen number; every row of section 11 with several steps, and all scenarios of the demonstration with 10, which includes signed messages and recovery; the step-number attack rebuilds the image at learning rate 0.1 with both defences off, is stopped by each defence alone, and leaves evidence with signed messages; an exact sum when values are clipped; the image of a grey sample with and without clipping; the option reaches the clients: the update that a client process writes after `run_server.py --local-steps` equals the reference loop, and the command line that `run_scenario` and `run_training` give the server, and the value that the two scripts pass on, are checked |
| Number of clients | `Cohort` accepts 3 to 7 and refuses 2, 8 and other types; the thresholds and all sizes are those of the tables in sections 2, 4 and 12b; `2t > n` and `t >= 3` for every `n`; eight clients at `+C` would decode wrongly, seven do not; with five clients every message of every scenario has the hash recorded with the code of the last commit before the extension, **recorded before any code is changed**: each scenario runs in one process with `play_scenario` (seed 0, one local step, target 2 for an attack), and the test records SHA-256 of sender, receiver, type and body of every message of every round, in the order in which they are handled; the bodies in both directions are taken by wrapping `Client.handle` and `Server.handle`. For this test each source of randomness is replaced by a fixed sequence that **starts again with every scenario**: `new_dh_key` as `client.py` imports it (a key built with `DHPrivateNumbers` from the next exponent of the sequence), `os.urandom` (one sequence for the whole process, which covers both modules that use it), and `secrets.randbelow` in `shamir.py`; and `sign` and `verify` are replaced by a fixed function of the signed bytes and its check in `kex`, `fingerprints`, `recovery` and `evidence`, because RSA-PSS draws its salt inside the library. No key is stored in the repository. A second, ordinary test compares the unsigned round message of every scenario with recorded bytes, and a roster for five clients with the bytes that the old code writes for the same keys; every row of section 11, with the step-number attack, **for every `n` and every target**, with no defence and with each defence alone. **Where defence B stops the round, the test checks that every client received `FINGERPRINT_LIST` and answered it with `ABORT`, and that its abort reason is the one of a different round message**, since a wrong number of clients would also give no upload; signed messages and evidence for every `n`; training for every `n`, with the average over `n` updates and the comparison with plain averaging; a complete run with real processes for 3 and 7 clients, and the number that `run_scenario` and `run_training` give the server; the expected result and the allowed numbers of every scenario for every `n`; no protocol function has a default for the cohort; the usage errors of `run_server.py` (2 and 8 clients, target 0 and `n + 1`, recovery with three); recovery for every `n` from 4 and every set of missing clients, before and after the upload, up to `n - t` and one more; for every `n` a survivor list with fewer than `t` clients and a request with fewer than `t` signatures are refused; recovery with three clients is refused in the client, the server and the scripts; a search over all survivor lists confirms the numbers in section 12b; the inputs of `T`, `h` and the survivor signature differ for different numbers, tested on the functions themselves, because in a round the length check comes first; `parse` refuses a message of the right length that names another number; an identifier that is not in the roster is refused by every function that takes one, `verify_evidence` included; rosters of different size are not equal |
| Different numbers of clients | one client, or the server, has another number: every client that notices aborts and does not upload, and nobody waits after a round has begun; the same over sockets; a client that the server does not expect is turned away, or stays in the queue, and gives status 1, while the others complete a round of their own; a malicious server that gives each client a list of the length it expects, with rosters of different sizes that share the keys of their common identifiers (otherwise every client aborts at the signatures and the test proves nothing): **no subset of the uploads** gives a readable sum, that is, a sum of masked uploads equal to the sum of their encoded updates, unless its members are a complete group with one roster, with every defence setting; the difference of two honest runs with 5 and 4 clients gives the update of client 5 and rebuilds its image, and with 7 and 5 the sum of those of 6 and 7 (limits, not guarantees) |
| Key files for another number | the files of an existing home with five clients work unchanged (the test writes such a home in the old format: a version-1 roster of five public keys and key files made with `save_key_file`, which is unchanged for the ids 1 to 5); a set-up for three over one for seven is refused without `--overwrite`, and with it leaves no key file of clients 4 to 7; a failed deletion, and an interruption before it, leave a complete new set-up, and the leftover key file is refused; a roster with a gap, with two or with eight clients, without its size field but with other than five entries, or with a size field that differs from its entries is refused; a roster for five is written without the field, and `"size": 5`, `"size": true` and `"size": 7.0` are refused; the scripts take the number from the roster and refuse an unsuitable scenario, target or option before they ask for a password |
| Comparison of trainings | `check_rounds` passes an honest run with 1 and with 10 steps, and a list with fewer than two models; it fails if one client does one step less, if it is given another number of steps than the clients used, if only a middle round is wrong, and if a round is clipped (the largest update is then above `C`); `run_training.py` returns 1 if the check fails, and if a round is missing although the check passes, and 0 for a large difference of the final models if every round passes |
| Defence B | missing fingerprint; different `h` and different `T`, each validly signed; copies of the client's own entry in every position; one entry replaced by a copy of another; fingerprint replayed from an earlier round; forged signature |
| State machine | second `ROUND_MSG` after the fingerprint step; duplicate and early messages; `ROUND_START` in the middle of a round; repeated round number; timeout |
| Masks | pair masks cancel; a different round, pair or fingerprint gives a different key; mixed defence switches do not cancel |
| Encoding | small negative values; values at `±C`, beyond `±C`, NaN and infinity; three to seven clients all at `+C` and all at `-C` decode exactly |
| Rounds | every row of the table in section 11; a missing client stops the round |
| Same model for everyone (section 12d) | the rigged arrays have the values of section 12d and pass every check of the round message; identical rows of `W1` give bit-identical products; `client_bin` against a direct computation, with a tie `w·x = c_k`; for every number of clients and every target with both defences on, also signed and, for four or more clients, with recovery: all upload, the sum is the true sum, no evidence record, `images_rebuilt == images_expected`; with seed 0 the clients 1, 2 and 4 of five, and 1, 2, 4, 6 and 7 of seven; an empty bin gives exactly zero and the top bin its image; the update of a lone client is recomputed bit for bit from its image; with 10 steps the round completes and the sum is true, also with real processes and 5 steps; the output of `run_demo.py`; the 18 recorded scenarios keep their bytes. The counts over 200 seeds are measured by a script and reported, not asserted |
| Secret sharing | for every `n`: every set of `t` to `n` shares rebuilds the secret, `t - 1` shares do not determine it (every secret is still possible); one changed share among more than `t`; a share not below `q`; `2^q mod p = 1` |
| Recovery, messages | each public value out of range, validly signed; a share entry with one changed bit, or moved to another pair, round or run; `t - 1` signatures only; a forged signature, a moved one, and a genuine one for other flags, another round or another run |
| Recovery, rounds | for five clients: every choice of one or two missing clients, with a closed connection and with a silent one; loss after the upload; three missing (the other numbers are in the row "Number of clients"); different survivor lists for different clients; a second list or request; a late upload with all pairwise masks stripped; a damaged share; a secret and a seed with leading zero bytes; a silent client while the others wait |
| Properties (randomized) | over random updates, keys and numbers of clients from 3 to 7: encode is clip-then-round to the grid; the `n` masked updates sum to the `n` plain ones exactly; a different fingerprint on one pair breaks the sum (defence A); the `n` encoded updates never wrap; `add_mod` is order-independent; the self mask cancels and separates round and client; any `t` shares rebuild a secret and a further one off the polynomial is refused |
| Robustness (fuzz) | random and mutated bytes to `unpack_frame` and every standalone parser raise only `ProtocolError` or a documented `ValueError`, never `IndexError`, `struct.error` or the like; one corrupted or random body injected into a live round leaves `Client.handle` and `Server.handle` without an exception escaping, in every state and every defence setting; a self-test shows the harness catches a parser that leaks a forbidden exception; and at the socket a hostile byte stream (a length field that lies, a truncated or drip-fed frame, a stall, a 16 MiB claim with nothing behind it) ends `recv_frame` in a `ProtocolError` within its time limit, never a hang nor a buffer the size of the claimed length |
| Web site | every scenario gives the expected verdict; the recording has every round and is refused if one is wrong; the data equals what the round produced; no key in an answer; a foreign `Host`, another site, another method, an unknown path, scenario or target are refused; the pages load from no other origin; every icon and script that the page asks for is there |
| Recovery, limits | the difference of two sums gives one update; defence A alone gives the correct sum of `t` clients that received the same message; a small error in a seed share among exactly `t` is not noticed when the Lagrange coefficient of that share is a whole number (for example the shares of 1, 2 and 3 with `t = 3`, and of 1, 2, 3 and 4 with `t = 4`); These tests document limits, not guarantees |
