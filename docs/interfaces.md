# Module Interfaces: the Round

The exact interface of the modules that run a round. The protocol rules are in [design-spec.md](design-spec.md); this file fixes names, arguments and behaviour so that modules and tests written separately fit together.

Common types:

```python
Outgoing  = list[tuple[MsgType, bytes]]             # messages a client sends to the server
PerClient = dict[int, list[tuple[MsgType, bytes]]]  # messages the server sends, by client id
```

All bodies follow the byte rules of DS-12. A round number is 0 .. 2^64 - 1.

## fingerprints.py (defence B, design section 6 step 3)

```python
FINGERPRINT_BYTES = 457     # r (8) ‖ id (1) ‖ h (32) ‖ T (32) ‖ signature (384)

fingerprint_signed_bytes(round_no, client_id, h, t) -> bytes
    # LABEL_FP ‖ r (8) ‖ id (1) ‖ h (32) ‖ T (32). ValueError on a bad round, id or length.

make_fingerprint(round_no, client_id, h, t, signing_key) -> bytes
    # the FINGERPRINT body, 457 bytes.

check_fingerprint_list(body, round_no, own_id, own_entry, h, t, roster) -> None
    # body = five FINGERPRINT bodies, ids 1..5 in order (2285 bytes).
    # For each position j: entry id == j; entry round == round_no; entry h == h; entry T == t;
    # the signature verifies under roster key j over bytes rebuilt from the caller's own
    # round_no, h, t and the position j (never from the received fields).
    # The entry at position own_id must be byte-identical to own_entry.
    # Any failure raises ProtocolError. ValueError only for the caller's own bad arguments.
```

## data.py

```python
digit_image(digit: int) -> numpy.ndarray
    # A 28x28 picture of the digit, drawn from a small built-in bitmap font, flattened to
    # float64 shape (784,), values in [0, 1]. Deterministic. ValueError unless 0 <= digit <= 9.
    # The ten images are all different and none is all zero.

default_sample(client_id: int) -> tuple[numpy.ndarray, int]
    # (digit_image(client_id), client_id) for client ids 1..5. ValueError otherwise.
```

## client.py (design section 6, rules DS-1, DS-6, DS-8, DS-13)

```python
class ClientState(enum.Enum):
    IDLE, WAIT_KEY_LIST, WAIT_ROUND_MSG, WAIT_FP_LIST, WAIT_RESULT

class Client:
    def __init__(self, client_id, signing_key, roster, sample, *, defence_a=True, defence_b=True)
    def handle(self, msg_type: MsgType, body: bytes) -> Outgoing
    def on_timeout(self) -> Outgoing
```

Constructor: `sample` is `(x, label)` with `x` float64 of shape (784,), finite, and `label` in 0..9. `ValueError` if the id is not 1..5, if the public half of `signing_key` is not the roster entry for `client_id`, or if the sample is malformed. The defence switches are fixed here and can never be changed by a message (DS-1).

Attributes, for reading only:

| Attribute | Meaning |
|---|---|
| `client_id`, `defence_a`, `defence_b` | as given |
| `state` | a `ClientState`; starts `IDLE` |
| `last_round` | the last round number accepted; starts at -1, so round 0 is acceptable |
| `result` | `None`, or the decoded sum (float64, shape (D,)) of the last completed round |
| `completed_rounds` | how many rounds reached `RESULT` |
| `uploaded` | whether a `MASKED_UPDATE` was sent in the current or most recent round |
| `abort_reason` | `None`, or a short text for the most recent abort. Local only; it is never sent |
| `encoded_update` | test-only hook (design section 8): the encoded vector `q` (uint32, shape (D,)) used in the most recent upload, else `None` |

`handle` never raises, whatever `MsgType` and bytes it is given. Behaviour by state:

| State | Message | Action | Returns | Next state |
|---|---|---|---|---|
| `IDLE` | `ROUND_START`, body 8 bytes, `r > last_round` | `last_round = r`; reset `uploaded`, `encoded_update`; new DH key | `[(KEY_ADVERT, advert)]` | `WAIT_KEY_LIST` |
| `IDLE` | `ROUND_START`, body 8 bytes, `r <= last_round` | refuse; set `abort_reason`; nothing else changes | `[(ABORT, r ‖ id)]` | `IDLE` |
| `IDLE` | anything else, including a malformed `ROUND_START` | ignore | `[]` | `IDLE` |
| `WAIT_KEY_LIST` | `KEY_LIST` | `check_key_list`; compute `T` | `[]` | `WAIT_ROUND_MSG` |
| `WAIT_ROUND_MSG` | `ROUND_MSG` | keep the bytes; `h = fingerprint(bytes)`; `parse(bytes, r)` | B on: `[(FINGERPRINT, entry)]`. B off: `[(MASKED_UPDATE, ...)]` | B on: `WAIT_FP_LIST`. B off: `WAIT_RESULT` |
| `WAIT_FP_LIST` | `FINGERPRINT_LIST` | `check_fingerprint_list` | `[(MASKED_UPDATE, ...)]` | `WAIT_RESULT` |
| `WAIT_RESULT` | `RESULT`, body `r (8) ‖ 4·D bytes`, same round | `result = decode_sum(...)`; `completed_rounds += 1`; erase round secrets | `[]` | `IDLE` |
| any state but `IDLE` | `ABORT` | abort the round, no reply | `[]` | `IDLE` |
| any state but `IDLE` | any other message, or any failed check | abort the round | `[(ABORT, r ‖ id)]` | `IDLE` |

- The `MASKED_UPDATE` body is `r (8) ‖ id (1) ‖ vector_to_bytes(y)`. To build it the client computes `u = compute_update(weights and learning rate of the round message, its own sample)`, `q = encode_update(u)`, and for every other client `j`: `shared_secret`, `derive_mask_key(secret, r, i, j, h if defence_a else None)`, `mask_vector`; then `y = apply_masks(q, i, masks)`. It sets `uploaded = True` and `encoded_update = q`. If `encode_update` raises, the round aborts and nothing is uploaded.
- Aborting a round: erase the DH private key, the received public values, every secret and mask key, `h`, `T` and the round message; set `abort_reason`; go to `IDLE`. `last_round` keeps its value, so the same round number is refused afterwards.
- A client signs at most one fingerprint and uploads at most once per round. The state table enforces this.
- `on_timeout()` in any state but `IDLE` aborts the round and returns `[(ABORT, r ‖ id)]`. In `IDLE` it returns `[]`.

## server.py (the honest server)

```python
class ServerState(enum.Enum):
    IDLE, WAIT_ADVERTS, WAIT_FINGERPRINTS, WAIT_UPDATES

class Server:
    def __init__(self, weights, learning_rate, *, expect_fingerprints=True)
    def start_round(self, round_no: int) -> PerClient
    def round_message_for(self, client_id: int) -> bytes
    def handle(self, client_id: int, msg_type: MsgType, body: bytes) -> PerClient
    def on_timeout(self) -> PerClient
    def decoded_sum(self) -> numpy.ndarray
    def apply_result(self) -> None
```

- `weights` is the tuple `(W1, b1, W2, b2)`; the server keeps its own copies. `expect_fingerprints` says whether the clients of this run have defence B on. The server never tells clients their switches.
- Attributes for reading: `state`, `round_no`, `weights`, `learning_rate`, `raw_sum` (`None`, or the uint32 sum of the last completed round), `aborted` (whether the most recent round was aborted), `abort_reason`, `received_updates` (a dict id -> uint32 vector of the masked updates received in the current or most recent round).
- `start_round(r)`: `ValueError` unless the state is `IDLE` and `r` is a valid round number. Clears `raw_sum`, `aborted`, `received_updates`. Returns `ROUND_START` for all five clients. State `WAIT_ADVERTS`.
- `round_message_for(client_id)`: the round message bytes for that client. The honest server returns the same bytes for everyone: `encode(RoundMessage(round_no, learning_rate, *weights))`.
- `handle` never raises for any client id 1..5, `MsgType` and bytes. A message from another client id is ignored. While `IDLE` every message is ignored (returns `{}`).

| State | Message from client `c` | Checks | When all five have arrived |
|---|---|---|---|
| `WAIT_ADVERTS` | `KEY_ADVERT` | 777 bytes; round field `== r`; id field `== c`; first one from `c` | to every client: `KEY_LIST` (the five bodies, ids 1..5 in order), then `ROUND_MSG` (`round_message_for(client)`). State `WAIT_FINGERPRINTS` if `expect_fingerprints`, else `WAIT_UPDATES` |
| `WAIT_FINGERPRINTS` | `FINGERPRINT` | 457 bytes; round; id; first one from `c` | to every client: `FINGERPRINT_LIST`. State `WAIT_UPDATES` |
| `WAIT_UPDATES` | `MASKED_UPDATE` | `9 + 4·D` bytes; round; id; first one from `c` | `raw_sum = add_mod(the five vectors)`; to every client: `RESULT` (`r ‖ vector_to_bytes(raw_sum)`). State `IDLE` |

- The honest server relays adverts and fingerprints without verifying signatures. The clients verify them, and the security of the protocol does not rely on the server.
- An `ABORT` from a client, a failed check, or any other message while a round is running aborts the round: `aborted = True`, `raw_sum = None`, state `IDLE`, and `ABORT` with body `r ‖ 0` goes to all five clients.
- `on_timeout()` while a round is running aborts it the same way. In `IDLE` it returns `{}`.
- `decoded_sum()` returns `decode_sum(raw_sum)`; `ValueError` if there is no sum. `apply_result()` adds `decoded_sum() / N_CLIENTS` to the weights (the average of the five updates); `ValueError` if there is no sum.

## attack.py (design section 10)

```python
ATTACKED_POSITIONS = slice(0, D - N_OUT)     # W1, b1 and W2; everything except b2

class MaliciousServer(Server):
    def __init__(self, weights, learning_rate, target_id, *, variant="suppression", expect_fingerprints=True)
    def round_message_for(self, client_id: int) -> bytes

recover_target_update(raw_sum) -> numpy.ndarray
reconstruct_input(update, learning_rate) -> numpy.ndarray
```

- `variant` is `"suppression"` or `"learning_rate"`; anything else, or a target outside 1..5, is a `ValueError`. Everything except `round_message_for` is inherited unchanged: the attack is only in which bytes each client receives.
- The target receives the honest round message. Every other client receives:
  - `"suppression"`: the same message with `W1` all zero and `b1` all -1;
  - `"learning_rate"`: the same message with the learning rate 0.
- `recover_target_update(raw_sum)` returns `decode_sum(raw_sum)` (float64, shape (D,)). Under the suppression attack it equals the target's update at `ATTACKED_POSITIONS`; under the learning-rate variant at every position.
- `reconstruct_input(update, learning_rate)` rebuilds the target's input from a recovered update: the gradient is `-update / learning_rate`; with `k` the hidden unit whose `gb1[k]` has the largest absolute value, the input is `gW1[k, :] / gb1[k]`. Returns float64 of shape (784,). `ValueError` if the learning rate is 0 or every `gb1` is 0.

## local.py (a whole round in one process, DS-11)

```python
@dataclass
class RoundOutcome:
    completed: bool                    # the server produced a sum and all five clients got RESULT
    raw_sum: numpy.ndarray | None      # the server's uint32 sum
    uploads: dict[int, numpy.ndarray]  # masked updates the server received, by client id
    aborted_clients: set[int]          # clients that aborted this round
    server_aborted: bool
    transcript: list[tuple[str, str, MsgType, int]]   # (sender, receiver, type, body length); names "server", "client1" ...

run_round(server, clients, round_no, *, tamper=None) -> RoundOutcome
```

- `clients` is a dict id -> `Client` holding exactly ids 1..5.
- It calls `server.start_round(round_no)` and then delivers messages one at a time, first in first out, until none is left. If the round is then neither completed nor fully aborted, it calls `on_timeout()` on the server and on every client (this stands in for the timers) and delivers what they return.
- `tamper`, if given, is called for every server-to-client message as `tamper(client_id, msg_type, body)` and returns the body to deliver, or `None` to drop the message. It lets a test play a server that changes or withholds messages in transit.
- The function only moves bytes between the state machines. It makes no protocol decision.
