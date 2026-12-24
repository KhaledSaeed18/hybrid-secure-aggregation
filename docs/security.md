# Security Properties

What this system protects, under which assumptions, by which mechanism, and what each
property does **not** cover. It is the security argument in one place; the byte-level rules
are in [design-spec.md](design-spec.md) and the exact interfaces in
[interfaces.md](interfaces.md). Every property ends with the tests that hold it.

The system is a pairwise-masking secure aggregation protocol: one server and 3 to 7
clients (five by default), one process each, over TCP. The server learns the sum of the
clients' model updates and, from one round and with defence A or B on, no single update, unless the
server rigs the model. A server that sends everyone the same rigged model still receives only the
correct sum, but it can make that sum reveal the image, the label and so the whole update of every
client that is alone in a bin of the model (design section 12d; section 5 and item 9 of
section 7). A malicious server is the adversary.

## 1. Threat model

- **The server is the adversary.** It relays every message and may read, change, drop,
  reorder or replay any of them, and it may send different messages to different clients. It
  chooses the model, the training settings and, with dropout recovery, who counts as
  present.
- **The clients are honest.** Each holds its own RSA signing key, encrypted on its own disk,
  and the list of the public keys of all clients (the roster), fixed before the first round
  and never taken from the network. The roster also fixes the number of clients and states it
  (DS-28, DS-30).
- An outsider on the network can do no more than the server, which already sees and controls
  every byte, so defending against the server covers the outsider.

## 2. Assumptions

The guarantees below hold only while all of these hold.

1. **Honest clients.** No client shares its secrets with the server or with another client.
2. **A trusted roster.** The public keys, and with them the number of clients, reach each client out of band; the server
   never supplies them. (A server that chose the keys could impersonate any client.)
3. **Secure randomness.** `os.urandom` and the library's key generation are unpredictable.
4. **Hard problems.** The Diffie-Hellman and RSA problems are hard at the 3072-bit level
   (about 128-bit strength), and SHA-256 is collision- and preimage-resistant.
5. **A correct library.** The `cryptography` library computes the primitives correctly and
   without exploitable timing leaks (see section 6).
6. **Per-round freshness for confidentiality across rounds**: see property C2, whose
   assumption the base protocol meets with a fixed number of clients, and dropout recovery or a change
   of the number of clients does not.

## 3. Confidentiality

### C1. A single update is never revealed (in one round)

**Property.** From one round the server learns the sum of the updates it aggregates and
nothing about any single update beyond that sum.

**Mechanism.** Each pair of clients `(i, j)` agrees on a secret through Diffie-Hellman
(public values signed, relayed by the server, which cannot compute the secret). HKDF turns
the secret into an AES-256 key; AES-256-CTR expands it into a mask of `D = 25,450` values
modulo `2^32`. Client `i` adds the mask of each pair with a larger id and subtracts the mask
of each pair with a smaller id, so in the sum every pair cancels. One masked update is one
pseudorandom vector.

**Why it holds.** An uploaded vector carries, besides the update, one mask for every
other client. To strip them the server would need the keys of all these masks, which require
the Diffie-Hellman secrets it cannot compute. If the server adds only some uploads, the
masks shared with the missing clients remain, so only the total of all participants is free
of masks (without recovery; with it, the server removes the masks of missing clients and
obtains a sum over at least `t` clients, design section 12b). The hiding is computational: it rests on AES-256-CTR being indistinguishable from
random (assumption 4).

**How large the crowd is.** The clients set their number, never the server. Without
recovery every sum covers all of them; with recovery the server may shrink it to the
threshold `t` (3 for four or five clients, 4 for six or seven). So at least three updates are
in every sum of **one round**, and this hides an update only with defence A or B on and only if
the model is not rigged (design section 12d): with
both off, the attack of section 10 of the design isolates one update for every number. With three clients an update hides among two others only.

**What breaks it.** If every other client gave the server its pairwise mask with the target,
the target would be exposed; with fewer, and with recovery off, the server learns the sum of
the honest clients' updates. With recovery on, `2t - n` clients that work with the server are
enough: one of five or seven, two of four or six. Such a client can sign two different survivor
lists, and the server can then collect both secrets of the target (design section 12b).
This is the honest-client assumption (assumption 1). The sum itself still reveals
information about the inputs. That is inherent to aggregation, not a break (section 7, item 3).
A server that sends every client the same rigged model uses exactly this: it still receives no
more than the sum, but it chooses the model so that the sum holds single images. From an image
the server also obtains the label and can recompute that client's whole update, bit for bit. The
defences cannot see it (design section 12d, scenario `same-model`).

**Tests.** `test_properties.py` (the masks cancel for any updates and keys; one differing
fingerprint breaks the sum); `test_rounds.py`, `test_net.py` (whole rounds, exact sums);
`test_masks.py`.

### C2. Confidentiality across rounds, and the cost of dropout recovery

**Property (base protocol).** Repeating a model over several rounds gives the server no new
information, because every sum covers all clients of the roster. This holds as long as the
number of clients stays the same.

**Limit (another number of clients).** Two runs with the same model and the same samples but
`n1 > n2` clients differ by the sum of the updates of the clients `n2 + 1` to `n1`: one update
for 5 and 4 clients, the sum of only two for 7 and 5. No attack is needed. The server cannot
change the number of clients, but it chooses the model and so can always use a change. In this
demonstration the starting model and the samples are fixed, so the limit always applies when
the number changes (design section 2). Real clients would have new data.

**Limit (dropout recovery on).** With recovery the server chooses the participant set per
round. If it runs the same model twice and drops one client from the second sum, the
difference of the two sums is that client's update exactly, because a client trains on the
same sample each round. Both defences pass, because every client received the same model in
each round.

**Consequence.** Recovery is an **optional switch, off by default.** No client-side check
closes the gap (a model that differs in one weight gives nearly the same update; refusing a
changed participant set would remove the point of recovery). Fresh data each round, or noise
added by the clients, would be needed, and neither is in scope. This is the known price of
dropout tolerance in this family of protocols and is stated as such.

**Tests.** `test_recovery_rounds.py` and the `recovery-difference` scenario demonstrate the
subtraction (pixel error 0); the design states it under section 12b "Limits".
`test_cohort.py` shows the one with two numbers of clients.

### C3. Stored signing keys

**Property.** A signing key file gives nothing to someone without the password.

**Mechanism.** The private key is encrypted with AES-256-GCM under a key derived from the
password by PBKDF2-HMAC-SHA-256 with 600,000 iterations (the count OWASP recommends) and a
16-byte random salt; the file header is authenticated. File mode is 0600.

**Why it holds.** PBKDF2 makes each guess cost time; the salt stops one table from serving
all files; GCM detects any change. A wrong password yields a wrong key and an
`InvalidTag`, so the password is never compared against a stored value. The password reaches
the program only through a hidden prompt or standard input, never a command-line argument or
an environment variable.

**What breaks it.** A weak password (PBKDF2 slows guessing, it does not stop it; the 8-char
minimum is a low bar) or a stolen key used in future rounds (old rounds stay safe: the
signing key never protected a mask, and old Diffie-Hellman keys are gone). Python cannot
wipe the password from memory reliably (see section 6).

**Tests.** `test_keystore.py` (wrong password, each field changed, low iteration count);
`test_enrol.py`.

## 4. Integrity and authenticity

### I1. Authentication of clients to each other

Every Diffie-Hellman public value is signed with RSA-3072 PSS (SHA-256, 32-byte salt). A
client checks each entry of the key list against the roster key of that position, over bytes
it rebuilds itself from its own round number and the received value, and requires its own
entry to be byte-identical to what it sent. The server holds no signing key the others
accept, so it cannot substitute a public value: a man-in-the-middle on the key exchange
fails. **Tests.** `test_kex.py`, `test_identity.py`.

### I2. Integrity of what a client trains on (the two defences)

Both defences rest on the SHA-256 fingerprint `h` of the exact bytes of the round message a
client received.

- **Defence A** feeds `h` into the mask-key derivation. Two clients that received different
  messages derive unrelated keys, so their masks do not cancel and the sum is noise. With
  recovery on, this covers disagreement **among the survivors** (a client dropped from the
  sum no longer disturbs it).
- **Defence B** has each client sign `(r, id, h, T)`; a client uploads only if the
  signed fingerprints of all clients are valid and equal to its own, each checked under the roster key of
  its position over bytes the client rebuilds itself. A mismatch means nobody uploads.

The fingerprint covers the whole round message, so the learning-rate-0 variant of the attack
(same weights, different training settings) is caught too. So is a server whose messages
differ only in the number of local steps: with a suitable model that alone would isolate one
client (design section 10). **Tests.** `test_fingerprints.py`, `test_rounds.py` (the
acceptance table), `test_masks.py`, `test_local_steps.py`.

### I3. Agreement on the key list

`T = SHA-256` over the round number and the ids and public values of all clients names one run
of one round, because it contains a fresh Diffie-Hellman value of each. It also fixes the
number of clients: another number gives an input of another length. It is in every signed
fingerprint and, with recovery, in the associated data of every encrypted share and in the
survivor-list signature. A replayed or cross-run message does not verify. With recovery,
rule DS-24 has a client send no fingerprint and no update before the encrypted share
entries of all other clients have decrypted, which proves that all hold the same `T` even
with defence B off.
**Tests.** `test_kex.py`, `test_recovery.py`, `test_recovery_rounds.py`.

### I4. Non-repudiation (the evidence extension)

With signed round messages on, the server signs each round message over
`("secagg/model/v1", r, T, h)`. A client that sees a different fingerprint keeps a 1,654-byte
record: two statements, each with a client signature and the server signature, over the same
`r` and `T` but different `h`. An honest server signs one message per round, so the record
proves it sent two. All four signatures are required (DS-17): without the client signatures a
replayed key list could make a restarted honest server sign twice for the same `r` and `T`.
Anyone with the roster and the server's public key checks the record offline. **Best effort:**
a server that withholds the fingerprint list is still stopped (nobody uploads) but leaves no
record. **Tests.** `test_evidence.py`, `test_rounds.py`.

### I5. Robustness against malformed input

The server controls every byte, so each parser must hold its contract on any input.
`unpack_frame` and the standalone parsers raise only `ProtocolError` (or a documented
`ValueError`) on arbitrary and mutated bytes, never another exception, and never accept a
malformed message; `Client.handle` and `Server.handle` never raise, turning a bad message
into an abort; the socket framing rejects a lying length field before reading a body, bounds
every wait, and reassembles a drip-fed frame. **Tests.** `test_fuzz.py`,
`test_net_hostile.py`.

## 5. Non-goals

The protocol does **not** provide these, by design:

- **No protection against comparing the sums of several rounds or runs.** The guarantees are
  for one round. Recovery and a change of the number of clients make such a comparison
  reveal single updates (C2).

- **No defence against the same malicious model sent to everyone.** Both defences compare
  messages; with one model there is nothing to compare. The scenario `same-model` shows it
  (design section 12d, after Fowl et al., *Robbing the Fed*, ICLR 2022): with both defences on,
  every client uploads, the sum is correct, and the server rebuilds the image of every client
  that is alone in a bin of the rigged model (three of five with the published
  seed). No client notices and no evidence is written.
- **No availability guarantee.** The server can stop a round or return a false sum. Dropout
  recovery tolerates a few lost clients after the fingerprint step (one of four, two of five
  or six, three of seven); it does not make the server cooperate.
- **No verifiable result.** A client cannot check that the returned sum is correct. The goal
  is confidentiality of the inputs, not correctness of the output.
- **No protection against colluding clients**, which the threat model excludes. With recovery
  on, a single one is enough with five or seven clients (C1).

## 6. Side channels and implementation notes

- **No secret byte string is compared with `==`.** Every byte-string equality in the protocol
  is on **public** data: received fingerprints, the key-list hash `T`, a client's own
  broadcast signature. An early exit leaks nothing an attacker does not already have, so no
  constant-time comparison helper is needed.
- **Tags and signatures are checked by the library.** Signatures go through
  `public_key.verify`, and the tags of key files and of encrypted shares through AES-256-GCM
  `decrypt`, which raises `InvalidTag`. A wrong password is detected by that tag, not by
  comparing the password.
- **Secret sharing is not constant-time.** With dropout recovery on, a client splits its mask
  exponent and its seed, and checks the shares it receives, with Python integers
  (`shamir.py`). The time of that arithmetic can depend on the values. The server sees only
  when a message arrives, over a network and after other work, but this was not measured. A
  production build would use a constant-time library.
- **Everything else that touches a secret runs in the library or on whole arrays:** the
  Diffie-Hellman exchange, HKDF and AES in the `cryptography` library, the training step and
  the masking in NumPy. Their timing was not measured either; this rests on assumption 5.
  The server chooses how many local steps a client does, so it can make the training up to
  ten times longer, but not more: the limit is built into the client (design section 9).
- **Memory.** Python cannot reliably erase a password or a secret from memory; the code drops
  its references on abort and at the end of a round, but a copy may linger. A production
  build would use a language with explicit zeroing.
- **No subgroup check on Diffie-Hellman public values.** Values are range-checked
  (`2 <= y <= p-2`) and signed by honest clients; the full subgroup test is left out on
  purpose, at about 0.1 s per value (design section 6). It is safe under the honest-client
  assumption.

## 7. Residual risks

1. **The honest-client assumption** carries the confidentiality of a single update (C1).
2. **The crowd is small:** 3 to 7 clients, and the number format allows no more. A larger
   crowd hides each update better.
3. **The sum reveals information** about the inputs; this is inherent to aggregation.
4. **Dropout recovery leaks a single update across two rounds** (C2); hence off by default.
   So does a change of the number of clients, which in this demonstration always keeps the
   samples (C2).
5. **The defences are heuristics**, in the words of their authors (Pasquini, Francati,
   Ateniese, ACM CCS 2022); no proof of security is claimed.
6. **The result is not verifiable** (section 5).
7. **Timing side channels were not measured,** and the secret sharing is not constant-time
   (section 6).
8. **A review by reading only** covered the round, server and network code; the basic modules
   had a review with deliberate code changes. All of it is under automated tests (3,750).
9. **The same rigged model for everyone** passes both defences and makes the correct sum reveal
   the image, the label and the whole update of each client alone in a bin of the model: three
   of five with the published seed (design section 12d). Nothing in this design detects it.

## 8. Primitive strengths

| Primitive | Parameter | Strength |
|---|---|---|
| Diffie-Hellman | RFC 3526 group 15, 3072-bit, generator 2 | ~128-bit |
| RSA signatures | 3072-bit, PSS, SHA-256, 32-byte salt | ~128-bit |
| AES | 256-bit, CTR for masks, GCM for key files and for the shares of dropout recovery | >=128-bit |
| HKDF, SHA-256 | 256-bit output | ~128-bit (limited by collisions) |
| Shamir secret sharing | `t` of `n`: 3 of 4, 3 of 5, 4 of 6 or 4 of 7, modulo the 3071-bit prime `q` | unconditional: `t - 1` shares reveal nothing |
| PBKDF2-HMAC-SHA-256 | 600,000 iterations, 16-byte salt | slows each password guess |

The primitives are set at or above the 128-bit level, so none of them is the weak point; the
password of a key file can be (C3). A
quantum computer would break Diffie-Hellman and RSA; AES-256 and SHA-256 would keep a reduced
but usable margin.
