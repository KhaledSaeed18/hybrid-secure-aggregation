---
title: "The critical lines"
description: "The short pieces of code on which the security depends, and the mistakes they avoid."
---

Most of the code moves bytes around. A few lines carry the security. This page shows them.

## A failed check cannot be ignored

An enumeration names the states of the client, and a small table assigns to each its one legal message type. The client looks up this table *before* it reads the content of a message:

```python
if msg_type != LEGAL_MESSAGE[self.state]:
    raise ProtocolError(f"message {msg_type!r} is not legal in {self.state.name}")
```

Functions that check received data either return a fully checked value or raise an error. Only the method `handle` turns such an error into an abort. This single place erases the round secrets, returns to the idle state and answers with `ABORT`:

```python
try:
    if self.state is ClientState.IDLE:
        return self._on_idle(msg_type, body)
    return self._on_running(msg_type, body)
except (ProtocolError, ValueError) as error:
    return self._abort(str(error))
```

A forgotten check would still be possible. But a *failed* check cannot be overlooked, as it could with functions that return true or false.

## Verifying what one expects, not what one is told

A signature proves only that someone signed certain bytes. The verifier must make sure that these are the bytes it cares about. The code never verifies over bytes copied from the message. This is the end of the check for entry `j` of a fingerprint list, where `h` and `t` are the client's *own* values:

```python
signed = fingerprint_signed_bytes(round_no, j, h, t)
if not verify(roster.public_key(j), signed, entry[T_END:]):
    raise ProtocolError(f"the fingerprint of client {j} has an invalid signature")
# We sign once per round, so any other entry under our id is not the one we sent.
if j == own_id and entry != own_entry:
    raise ProtocolError("our own fingerprint was changed")
```

Only the signature itself is taken from the entry. A valid result therefore means that client `j` signed the same round number, fingerprint and key-list hash that this client holds.

Key adverts are checked in the same way. There, the public value has to come from the message, because the client cannot know it in advance. The round number and the identifier are again the client's own.

## Negative numbers

[The path from real numbers to integers](/docs/protocol/encoding.html#the-trap) goes through signed 64-bit integers, because the direct conversion turned negative values into 0.

```python
rounded = np.rint(np.clip(u, -CLIP, CLIP) * SCALE)  # round half to even
return (rounded.astype(np.int64) % MODULUS).astype(np.uint32)
```

## The context of a mask key

```python
info = LABEL_MASK + pack_round(round_no) + encode_id(min(i, j)) + encode_id(max(i, j))
# The flag keeps keys made with and without defence A apart.
if fingerprint is None:
    info += b"\x00"
else:
    info += b"\x01" + fingerprint
```

The smaller identifier always comes first, so both clients build the same string. All fields have a fixed length, so two different inputs cannot produce the same bytes.

## Releasing shares, once

The rule that a share holder [never releases both shares](/docs/extensions/recovery.html) of one client is the core of recovery. In the code it is one choice for each client, made from the list that the client itself has signed. The shares are then dropped at once:

```python
reply = release_shares(
    self.last_round, self.client_id, self._flags, self._held, self.cohort
)
# DS-20: what is gone cannot be released a second time.
self._held = None
```

## Leading zeros

The server rebuilds a secret as a large integer and turns it back into bytes before it derives a key. In about one case of 256 the number begins with a zero byte and has a shorter natural encoding. That would give a different key and leave a mask in the sum. Both values are therefore padded to their full width, 32 bytes for a seed and 384 for a Diffie-Hellman value.

This kind of fault is nasty, because the program works in 255 of 256 runs. A test constructs such a value on purpose.

## Writing a key file

The program creates a new temporary file in the same directory, with mode `0600` from the first moment. It writes the content, forces it to disk, and then moves the file over the target in one step. If the program stops before the move, the old key file is untouched, and no other ordinary user can read the new one at any time.

Key setup refuses a directory that other users can access, and one inside the source tree, where a key could be committed by mistake.

## Passwords and error messages

Passwords are read from a hidden prompt or from standard input. Error messages need attention as well: a Python encoding error contains the text that failed, which here would be the password. The code replaces it with an error of its own.

## Erasing a round

At the end of every round, completed or aborted, one method drops the Diffie-Hellman keys, the seed, the shares held for others and all other data of the round. Shared secrets and mask keys are never stored in the client object at all. They exist only as local variables while the masks are computed.

One value is kept on purpose: the client holds its encoded update until the next round, so that tests can compare the server's sum with the true one. It is never sent.

## Limits on the network

A length above 16 MiB is refused before any memory is reserved for it. During a round every wait has a deadline, and no message can extend it. Before the first round, the server closes connections that do not introduce themselves in time, and keeps at most 32 of them.
