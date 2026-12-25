# Module Interfaces: the Round

The exact interface of the modules that run a round. The protocol rules are in [design-spec.md](design-spec.md); this file fixes names, arguments and behaviour so that modules and tests written separately fit together.

Common types:

```python
Outgoing  = list[tuple[MsgType, bytes]]             # messages a client sends to the server
PerClient = dict[int, list[tuple[MsgType, bytes]]]  # messages the server sends, by client id
```

All bodies follow the byte rules of DS-12. A round number is 0 .. 2^64 - 1. `n` is the number of clients, 3 to 7. Sizes given as one number are those for five clients; design section 4 has the formulas.

## cohort.py (the clients of a run, DS-28 and DS-29)

```python
# params.py
MIN_CLIENTS = 3                    # also the smallest number of updates in one sum (DS-29)
MAX_CLIENTS = 7                    # the overflow bound of design section 8
DEFAULT_CLIENTS = 5

@dataclass(frozen=True)
class Cohort:
    n: int                         # ValueError unless it is an int (not a bool) from MIN_CLIENTS to MAX_CLIENTS
    ids -> tuple[int, ...]         # (1, ..., n)
    threshold -> int               # max(MIN_CLIENTS, n // 2 + 1)
    allows_recovery -> bool        # threshold < n, so False only for three clients
    def has(self, client_id) -> bool        # client_id is an int (not a bool) and one of the ids
    def check_id(self, client_id) -> None   # ValueError "client id must be 1 to <n>" for any other id,
                                            # and for a value that is not an int (True, 1.0, "1")
    def check_recovery(self) -> None        # ValueError unless allows_recovery

Cohort.of(ids) -> Cohort           # the cohort whose ids are exactly these; ValueError if they are not 1 to n, as ints
```

- `params.py` has no `N_CLIENTS`, `CLIENT_IDS` or `THRESHOLD` any more. It checks `MAX_CLIENTS * CLIP * SCALE < MODULUS // 2` when it is loaded, and `cohort.py` checks `2 * threshold > n` for every allowed `n` when it is loaded.
- **The value is passed on explicitly.** A protocol function that needs the number has a parameter `cohort` **without a default**, so that nobody can forget it and get five by accident. A function that has the roster takes `roster.cohort` and has no such parameter. Only `Server` has a default, `Cohort(DEFAULT_CLIENTS)`. The views of one round (`play_scenario`, `traced_round`, `replay`, `site`) have no parameter for it and always use five clients.
- **Every function that takes `own_id` and a cohort or a roster calls `cohort.check_id(own_id)` first.** `kex.encode_id` accepts 1 to `MAX_CLIENTS` and is no membership check. `Roster.public_key` raises `KeyError` for an id that is not in it, so the id is checked before. Every other membership test of an id uses `cohort.has`, never `in cohort.ids`, because `True in (1, 2, 3)` is true in Python: `Server.handle`, `Server.client_gone`, the turn-away of the socket server, `shamir.combine`, `load_identity` and `verify_evidence`.
- In code the threshold is always written `cohort.threshold`. A parameter named `t` is the key-list hash `T`, as before; no new code uses `t` for anything else.
- No size for five clients stays as a constant: `ROUNDMSG_BYTES`, `ROUNDMSG_HEADER_BYTES`, `evidence.SIGNED_ROUNDMSG_BYTES` (now `roundmsg_bytes(cohort) + SIG_BYTES`), the header struct of `roundmsg.py` and the expected lengths in `server.py` become functions of the cohort.

```python
# identity.py
class Roster:
    def __init__(self, keys: dict[int, RSAPublicKey])   # ids exactly 1..n, n from 3 to 7: ValueError otherwise
    cohort -> Cohort
    public_key(client_id) -> RSAPublicKey               # KeyError for an id that is not in the roster
    save(path), load(path)                              # load: ValueError for anything malformed (DS-30)
    # The file: {"version": 1, "clients": {"1": base64 DER, ...}}, and "size": n as a third key
    # for every n except 5. Without "size" there must be exactly five entries.
    __eq__                                              # the same ids and the same keys
```

- **Who takes it from where (DS-28).** `Client` from its `Roster` and from nothing else: it has no parameter for it. `Server` from its argument. `create_keys` from the ids in `passwords`. `run_scenario`, `run_training` and the scripts that start all processes from the roster file.

Two helpers are shared by several modules:

```python
wire.split_evenly(data, size) -> list[bytes]       # the entries of a list whose entries have equal length
masks.derive_key(secret, info) -> bytes            # HKDF-SHA-256 without salt, 32 bytes: every key derivation of a round
```

## fingerprints.py (defence B, design section 6 step 3)

```python
FINGERPRINT_BYTES = 457     # r (8) ‖ id (1) ‖ h (32) ‖ T (32) ‖ signature (384)

fingerprint_signed_bytes(round_no, client_id, h, t) -> bytes
    # LABEL_FP ‖ r (8) ‖ id (1) ‖ h (32) ‖ T (32). ValueError on a bad round, length, or an id
    # that no cohort has (kex.encode_id: 1 to MAX_CLIENTS).

make_fingerprint(round_no, client_id, h, t, signing_key) -> bytes
    # the FINGERPRINT body, 457 bytes.

check_fingerprint_list(body, round_no, own_id, own_entry, h, t, roster) -> None
    # body = n FINGERPRINT bodies, ids 1..n in order (457 n bytes), with n from the roster.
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
    # (digit_image(client_id), client_id) for client ids 1..MAX_CLIENTS. ValueError otherwise.

render_image(x) -> str
    # The 28x28 image as 28 lines of text, '#' where the value is at least 0.5, '.' elsewhere.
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

Constructor: `sample` is `(x, label)` with `x` float64 of shape (784,), every value in `[0, 1]`, and `label` in 0..9. `ValueError` if the id is not in the roster, if the public half of `signing_key` is not the roster entry for `client_id`, or if the sample is malformed. The defence switches are fixed here and can never be changed by a message (DS-1).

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

- The `MASKED_UPDATE` body is `r (8) ‖ id (1) ‖ vector_to_bytes(y)`. To build it the client computes `u = compute_update(weights and learning rate of the round message, its own sample, local_steps=the number in the round message)`, `q = encode_update(u)`, and for every other client `j`: `shared_secret`, `derive_mask_key(secret, r, i, j, h if defence_a else None)`, `mask_vector`; then `y = apply_masks(q, i, masks)`. It sets `uploaded = True` and `encoded_update = q`. If `encode_update` raises, the round aborts and nothing is uploaded.
- Aborting a round: erase the DH private key, the received public values, every secret and mask key, `h`, `T` and the round message; set `abort_reason`; go to `IDLE`. `last_round` keeps its value, so the same round number is refused afterwards.
- A client signs at most one fingerprint and uploads at most once per round. The state table enforces this.
- `on_timeout()` in any state but `IDLE` aborts the round and returns `[(ABORT, r ‖ id)]`. In `IDLE` it returns `[]`.

## server.py (the honest server)

```python
class ServerState(enum.Enum):
    IDLE, WAIT_ADVERTS, WAIT_FINGERPRINTS, WAIT_UPDATES

class Server:
    def __init__(self, weights, learning_rate, *, cohort=Cohort(DEFAULT_CLIENTS),
                 expect_fingerprints=True, local_steps=DEFAULT_LOCAL_STEPS)
    def start_round(self, round_no: int) -> PerClient
    def round_message_for(self, client_id: int) -> bytes
    def handle(self, client_id: int, msg_type: MsgType, body: bytes) -> PerClient
    def on_timeout(self) -> PerClient
    def decoded_sum(self) -> numpy.ndarray
    def apply_result(self) -> None
```

- `weights` is the tuple `(W1, b1, W2, b2)`; the server keeps its own copies. `expect_fingerprints` says whether the clients of this run have defence B on. The server never tells clients their switches.
- Attributes for reading: `cohort`, `state`, `round_no`, `weights`, `learning_rate`, `raw_sum` (`None`, or the uint32 sum of the last completed round), `aborted` (whether the most recent round was aborted), `abort_reason`, `received_updates` (a dict id -> uint32 vector of the masked updates received in the current or most recent round).
- `start_round(r)`: `ValueError` unless the state is `IDLE` and `r` is a valid round number. Clears `raw_sum`, `aborted`, `received_updates`. Returns `ROUND_START` for all clients. State `WAIT_ADVERTS`.
- `round_message_for(client_id)`: the round message bytes for that client. The honest server returns the same bytes for everyone: `encode(RoundMessage(...))` with its weights, learning rate and number of local steps.
- `handle` never raises for any client id, `MsgType` and bytes. A message from an id outside the cohort is ignored. While `IDLE` every message is ignored (returns `{}`).

| State | Message from client `c` | Checks | When all `n` have arrived |
|---|---|---|---|
| `WAIT_ADVERTS` | `KEY_ADVERT` | 777 bytes; round field `== r`; id field `== c`; first one from `c` | to every client: `KEY_LIST` (the `n` bodies, ids 1..n in order), then `ROUND_MSG` (`round_message_for(client)`). State `WAIT_FINGERPRINTS` if `expect_fingerprints`, else `WAIT_UPDATES` |
| `WAIT_FINGERPRINTS` | `FINGERPRINT` | 457 bytes; round; id; first one from `c` | to every client: `FINGERPRINT_LIST`. State `WAIT_UPDATES` |
| `WAIT_UPDATES` | `MASKED_UPDATE` | `9 + 4·D` bytes; round; id; first one from `c` | `raw_sum = add_mod(the n vectors)`; to every client: `RESULT` (`r ‖ vector_to_bytes(raw_sum)`). State `IDLE` |

- The honest server relays adverts and fingerprints without verifying signatures. The clients verify them, and the security of the protocol does not rely on the server.
- **Late frames.** Every client message starts with its round number. While a round is running, a message whose body is at least 8 bytes long and whose round field is **smaller** than the current round is a late frame from an earlier round: it is ignored (returns `{}`) and does not disturb the current round. This holds for every message type, `ABORT` included.
- An `ABORT` from a client for the current round, a failed check (including a round field greater than the current round, and a body shorter than 8 bytes), or any other message while a round is running aborts the round: `aborted = True`, `raw_sum = None`, state `IDLE`, and `ABORT` with body `r ‖ 0` goes to all clients.
- `on_timeout()` while a round is running aborts it the same way. In `IDLE` it returns `{}`.
- `decoded_sum()` returns `decode_sum(raw_sum)`; `ValueError` if there is no sum. `apply_result()` adds `decoded_sum()` divided by the number of updates in the sum to the weights (their average); `ValueError` if there is no sum.

## attack.py (design section 10)

```python
ATTACKED_POSITIONS = slice(0, D - N_OUT)     # W1, b1 and W2; everything except b2

class MaliciousServer(Server):
    def __init__(self, weights, learning_rate, target_id, *, variant="suppression", **options)   # the options of Server
    def round_message_for(self, client_id: int) -> bytes

recover_target_update(raw_sum) -> numpy.ndarray
reconstruct_input(update, learning_rate) -> numpy.ndarray
build_server(weights, learning_rate, *, attack=None, target_id=1, recovery=False, **options) -> Server
```

- `variant` is `"suppression"` or `"learning_rate"`; anything else, or a target outside the cohort, is a `ValueError`. Everything except `round_message_for` is inherited unchanged: the attack is only in which bytes each client receives.
- The target receives the honest round message. Every other client receives:
  - `"suppression"`: the same message with `W1` all zero and `b1` all -1;
  - `"learning_rate"`: the same message with the learning rate 0.
- `recover_target_update(raw_sum)` returns `decode_sum(raw_sum)` (float64, shape (D,)). Under the suppression attack it equals the target's update at `ATTACKED_POSITIONS`; under the learning-rate variant at every position.
- `reconstruct_input(update, learning_rate)` rebuilds the target's input from a recovered update: `-update / learning_rate` is the gradient, or with several local steps the sum of the gradients; with `k` the hidden unit whose `gb1[k]` has the largest absolute value, the input is `gW1[k, :] / gb1[k]`. Returns float64 of shape (784,). `ValueError` if the learning rate is 0 or every `gb1` is 0.
- `build_server` returns the server for an attack: `None` gives the honest `Server`, one of `VARIANTS` a `MaliciousServer`, `DIFFERENCE` a `DifferencingServer` (see the part on dropout recovery) and `SAME_MODEL` a `SameModelServer` (see the part on the same model for everyone). The script `run_server.py` and `trace.py` both use it.

## local.py (a whole round in one process, DS-11)

```python
@dataclass
class RoundOutcome:
    completed: bool                    # the server produced a sum and all clients got RESULT
    raw_sum: numpy.ndarray | None      # the server's uint32 sum
    uploads: dict[int, numpy.ndarray]  # masked updates the server received, by client id
    aborted_clients: set[int]          # clients that aborted this round
    server_aborted: bool
    transcript: list[tuple[str, str, MsgType, int]]   # (sender, receiver, type, body length); names "server", "client1" ...

run_round(server, clients, round_no, *, tamper=None) -> RoundOutcome
```

- `clients` is a dict id -> `Client` whose ids are those of `server.cohort`, or some of them. An id that is missing stands for a client that is gone from the start: messages to it are dropped, and the round ends through the time limits. (Over sockets such a round would not begin at all, because the server waits for every client before `ROUND_START`.) `ValueError` for an id outside the cohort. The rosters of the clients may name another number; that is how the tests play a disagreement.
- It calls `server.start_round(round_no)` and then delivers messages one at a time, first in first out, until none is left. If the round is then neither completed nor fully aborted, it calls `on_timeout()` on the server and on every client (this stands in for the timers) and delivers what they return.
- `tamper`, if given, is called for every server-to-client message as `tamper(client_id, msg_type, body)` and returns the body to deliver, or `None` to drop the message. It lets a test play a server that changes or withholds messages in transit.
- The function only moves bytes between the state machines. It makes no protocol decision.

# Module Interfaces: Processes and Scripts

Everything above runs in one process. This part puts the same state machines behind real sockets, one process per party, and adds the command-line scripts.

## enrol.py (keys on disk, design section 3)

```python
default_home() -> pathlib.Path
    # The directory for key files and the roster: the value of the environment variable
    # SECAGG_HOME if set, else ~/.secagg . It is outside the repository (DS-4).

key_file_path(home, party_id) -> pathlib.Path         # home / "client<N>.key", or "server.key" for SERVER_ID
roster_path(home) -> pathlib.Path                      # home / "roster.json"

create_keys(home, passwords: dict[int, str], *, overwrite=False) -> Roster
    # Generates one RSA signing key per client, writes one encrypted key file each and the roster.
    # `passwords` must hold exactly ids 1..n with n from 3 to 7 (or 0..n, which also creates the
    # server's key: see the part on signed round messages), each password at least 8 characters:
    # ValueError otherwise.
    # Creates `home` with mode 0700 if missing. FileExistsError if any target file, or the key
    # file of any client 1..MAX_CLIENTS, exists and overwrite is False (nothing is written then).
    # With overwrite, the key files of clients above n are deleted after the last move.
    # ValueError if `home` exists and is accessible by group or others (any of mode bits 0o077),
    # or if `home` lies inside the source tree of this project (DS-4).
    # The files are prepared first and then moved into place one by one: an error during
    # preparation changes nothing, but the moves are not one atomic step.
    # Every leftover file is tried. If any deletion fails: LeftoverFilesError, a subclass of
    # OSError, that names every file left and says that the new set-up is complete; the script
    # then prints the files it wrote as well. Any other OSError means the set-up did not complete.
leftover_key_files(home, cohort) -> list[pathlib.Path]   # key files of clients above cohort.n that exist
check_new_setup(home, cohort, *, with_server=False, overwrite=False) -> None
    # The checks of create_keys that need no password: the files that exist, the place and the mode
    # of `home`. create_keys calls it too.
read_passwords(cohort, *, same_password, confirm, with_server=False) -> dict[int, str]
    # One password for each client of the cohort, in the order of the ids, then the server's.

load_identity(home, client_id, password, *, roster=None) -> tuple[RSAPrivateKey, Roster]
    # With `roster`, the roster that the caller has read already is used and the file is not read
    # again, so a process reads its roster once.
    # Loads the roster and the client's key file, and checks that the public half of the key
    # equals the roster entry for client_id (design section 3). KeyFileError on any failure,
    # including a missing or malformed roster, a client that is not in it, a key that does not match the roster, and a
    # `home` that is accessible by group or others.
```

## net.py (the state machines over TCP, design sections 4 and 6)

```python
@dataclass
class RoundReport:
    round_no: int
    completed: bool                  # the server produced a sum
    raw_sum: numpy.ndarray | None
    received_updates: dict[int, numpy.ndarray]
    abort_reason: str | None

serve(server, listener, rounds, *, first_round=0, apply_results=True, timeout=TIMEOUT_SECONDS, on_event=None) -> list[RoundReport]
run_client(client, sock, *, timeout=TIMEOUT_SECONDS, on_event=None) -> bool
open_listener(host="127.0.0.1", port=0) -> socket.socket      # bound and listening; port 0 picks a free port
connect(host, port, timeout=TIMEOUT_SECONDS) -> socket.socket
```

- `serve` takes a listening socket. It reports for how many clients it waits, and accepts connections until every client of `server.cohort` has sent `HELLO` with its id (a connection whose first frame is not a valid `HELLO`, or whose id is taken or outside the cohort, is closed and ignored, with an event line that gives the reason). This waiting has no time limit. A client that has said `HELLO` and then closes its connection **before the first round starts** loses its place, so the same id can connect again. A connection that has not said `HELLO` within `timeout` seconds of connecting is closed. At most 32 connections that have not yet said `HELLO` are kept; a further one is closed at once, a real client's included, until one of the 32 speaks, leaves or runs out of time (availability is not a goal, design section 2; the limit only bounds the open files). An error while accepting a connection is ignored, never raised, and `serve` waits a moment (0.05 s) before it tries again. It then runs `rounds` rounds numbered `first_round`, `first_round + 1`, ...: it calls `server.start_round`, sends what the server returns, and passes every received frame to `server.handle(client_id, ...)`, sending the replies. There is **one deadline of `timeout` seconds for each step and all clients together**, which a message does not restart: at its end `serve` reads at most one more frame from each client, if it is already there, and then calls `server.on_timeout()`. A connection that closes or sends a broken frame during a round counts as that client being missing: the server is told at once through `client_gone` and the round is aborted (design section 2: dropouts are not handled). After a completed round, if `apply_results` is true it calls `server.apply_result()`. After a round that was aborted it waits a short moment (about 0.2 s) and discards frames still in flight from that round before starting the next one; a frame that arrives even later is covered by the late-frame rule of the server. When all rounds are done it closes every connection and returns one `RoundReport` per round. It never raises because of what a client sends.
- `run_client` takes a connected socket. It sends `HELLO`, then loops: while the client is `IDLE` it waits for a frame without a time limit (`recv_frame(sock, None)`); during a round it waits at most `timeout` seconds and calls `client.on_timeout()` if nothing arrives. Every frame goes to `client.handle`, and the replies are sent. It returns `True` when the server closes the connection while the client is `IDLE`; if the connection breaks during a round the client aborts that round (`on_timeout()`) and the function returns `False`. While the client is `IDLE` the wait for the first byte of a frame has no limit; once a frame has started, the rest must arrive within the constant `TIMEOUT_SECONDS` whatever `timeout` is (design section 2). It never raises because of what the server sends.
- `on_event`, if given, is called with one short line of text at each step worth showing (connection, round start, message received or sent with its type and size, abort with the local reason, result). It is for the demonstration output only; it must never receive key material, passwords or update values.
- Both functions use only `wire.send_frame` / `wire.recv_frame` for the transport and make no protocol decision of their own.

## The demonstration: scenarios.py, processes.py, handover.py, demo.py, cli.py and the scripts

| Module | Holds |
|---|---|
| `scenarios.py` | the scenarios as data |
| `processes.py` | starting, watching and stopping the processes, signals included |
| `handover.py` | the lines and files through which the processes report to the program that started them |
| `results.py` | comparing the numbers of a scenario, and the expected results |
| `demo.py` | running a scenario or a training with one process per party |
| `cli.py` | `exit_status`, the error handling that all scripts share |

The files in `scripts/` are thin command-line wrappers that add `src/` to `sys.path`, parse arguments with `argparse`, read passwords, and call these modules.

```python
# scenarios.py
SCENARIOS: dict[str, Scenario]      # name -> settings
@dataclass(frozen=True)
class Scenario:
    title: str
    attack: str | None              # None, "suppression" or "learning_rate"
    defence_a: bool
    defence_b: bool

# results.py
@dataclass
class ScenarioResult:
    scenario: str
    completed: bool
    uploads: int                    # how many masked updates the server received
    sum_equals_true_sum: bool | None        # None when there is no sum
    sum_equals_target_update: bool | None   # at the attacked positions (suppression) or everywhere (learning_rate); None when there is no sum or no attack
    reconstruction_error: float | None      # largest pixel error of the rebuilt image; None unless the attack worked
    reconstructed: numpy.ndarray | None     # the rebuilt 784 values, when available
    cohort: Cohort = field(kw_only=True)   # required, keyword only; needed to judge the numbers. replay removes it from the data of the web page

compare(name, target_id, uploads, survivors, sums, updates, cohort, *, local_steps) -> ScenarioResult   # local_steps: see the same-model part
found_by_attack(attack, sums) -> numpy.ndarray | None   # the numbers an attacking server looks at
as_expected(result, target_id=1) -> bool        # whether the result is the one the design gives

# demo.py
run_scenario(name, home, passwords, *, target_id=1, local_steps=1, python=sys.executable, timeout=60.0, echo=None) -> ScenarioResult

# processes.py
run_processes(server_arguments, client_options, home, passwords, python, deadline, echo, *, server_password=None) -> list[str]   # one client for each key of client_options
temporary_directory() -> tempfile.TemporaryDirectory
install_stop_handlers() -> None

# handover.py
listening_line(port) -> str,  uploads_line(round_no, uploads) -> str,  survivors_line(round_no, survivors) -> str
last_round(server_lines) -> tuple[int | None, tuple[int, ...] | None]    # (uploads, survivors)
sum_file_name(round_no), update_file_name(client_id, round_no), evidence_file_name(client_id, round_no) -> str
save_dump(path, array) -> None                  # numpy file with mode 0600

# cli.py
exit_status(action) -> int
```

- `compare` makes the exact integer comparisons of section 11. `sums` holds the raw sum of every round, `None` for an aborted one, and `updates` a dictionary for every round, from client id to encoded update. `run_demo.py` and the web page share it.
- `run_processes` starts the server, waits for the line with its port, starts the clients, and returns the lines the server printed. `client_options` maps the id of every client to its further command-line options. `DemoError` (from `errors.py`) if a process fails or the deadline passes. No process is left behind when it returns or raises.
- `exit_status` calls the action and returns 0, or 1 if it returns `False`. The errors that user input, files or the network can cause are printed as one line and give 1. Any other exception is a programming error and is not caught.

- The scenario names are `honest`, `attack`, `attack-defence-a`, `attack-defence-b`, `attack-both`, `lr-attack`, `lr-attack-defence-a`, `lr-attack-defence-b`.
- `run_scenario` reads the cohort from the roster in `home` and starts REAL PROCESSES: one server (`scripts/run_server.py --clients n`) and `n` clients (`scripts/run_client.py`), on a free local port. `ValueError` before any process starts if `passwords` does not hold exactly the ids of the cohort (and 0 for the server, which a signed scenario needs and the others ignore), the target is not one of them, or the scenario is not defined for `n`. `KeyFileError` for a missing or malformed roster. It reads the roster once and uses that one for the passwords, the number and the evidence; each child process reads its own. Changing the key directory during a run is not supported: the run then fails with `DemoError`, or its rounds abort, as for any disagreement. Each client gets its password through standard input, never through arguments or the environment (DS-4). The server process writes its sum, and each client process its encoded update, to files in a fresh temporary directory, which is the demonstration's stand-in for the test-only hook of design section 8; `run_scenario` reads them, makes the exact integer comparisons, and deletes the directory. `echo`, if given, receives each line the processes print.
- `scripts/setup_keys.py [--home DIR] [--clients 5] [--same-password] [--overwrite]`: a number outside 3 to 7 is a usage error (status 2). Calls `check_new_setup` and, with `--overwrite`, prints the `leftover_key_files` that it will delete. Then it asks for the password of each client with `getpass` (twice each, they must match), or once with `--same-password`; if standard input is not a terminal it reads them from it, one per line. Calls `create_keys`. Prints where the files were written and which key files of a larger set-up were deleted, never a password or key.
- `scripts/run_server.py --port N [--clients 5] [--home DIR] [--rounds 1] [--attack suppression|learning_rate|same_model] [--target N] [--no-fingerprints] [--seed 0] [--learning-rate 0.1] [--local-steps 1] [--dump DIR]`: runs `net.serve`. A learning rate outside 0 to 1, or a number of local steps outside 1 to 10, gives status 1 at once, because every client would refuse it. A number of clients outside 3 to 7, a target outside 1 to that number (also without `--attack`), and `--recovery` with three clients are usage errors (status 2). With `--dump` it writes the raw sum of each completed round to `DIR/sum-round<R>.npy` (file mode 0600).
- Every script that reads the roster prints one line with the number of clients in it: `roster: N clients`. `run_server.py` prints `waiting for N clients`, and for a client it turns away `connection refused: client <id> is not one of the N clients`. All three are the processes' own output.
- The order in every script: options (argparse; status 2), then the roster (status 1), then the passwords.
- `scripts/run_client.py --id N --port N [--host 127.0.0.1] [--home DIR] [--no-defence-a] [--no-defence-b] [--dump DIR]`: an id outside 1 to 7 is a usage error (status 2). It loads the roster and checks that `N` is in it and, with `--recovery`, that the cohort allows it (status 1 otherwise), then reads the password (getpass on a terminal, else one line from standard input), calls `load_identity`, builds the client with `data.default_sample(N)`, runs `net.run_client`. With `--dump` it writes the encoded update of each upload to `DIR/update-client<N>-round<R>.npy` (file mode 0600, because the file holds an unmasked update). The script exits with status 1 if the connection broke in the middle of a round, or ended before the first round began (`client.last_round < 0`). The dump options are demonstration instrumentation and say so in their help text.
- `scripts/run_demo.py [--home DIR] [--same-password] [--scenario NAME ...] [--target N] [--local-steps 1]`: checks its options (`--target` 1 to 7, else status 2), then takes the number of clients from the roster and refuses a target or a scenario that does not fit it (status 1), then asks for the passwords once, runs the chosen scenarios (default: `honest`, `attack`, `attack-defence-a`, `attack-defence-b`, `lr-attack`), and prints for each one a short plain summary: what the server sent, how many clients uploaded, whether the sum equals the true sum, whether it equals the target's update, and for a successful attack the rebuilt image next to the target's real image using `render_image`. It ends with a table of all scenarios and exits with status 0 only if every scenario gave the result the design expects (section 11).
- Exit status of every script: 0 on success, 1 on a handled error with a one-line message (wrong password, missing key file, connection refused). No traceback for these.
- `run_demo.py` treats the signals SIGTERM and SIGHUP like Ctrl-C: the child processes are stopped and the temporary directory is removed before it exits. (SIGKILL cannot be handled.)

# Module Interfaces: Training over Several Rounds

One round shows that the sum is protected. Several rounds show that the protected protocol still trains the model, and that it trains the **same** model as federated averaging with no protection. In a single round the only difference is the rounding of the fixed-point encoding, as long as no value is clipped (design section 8).

## training.py

```python
ROUNDING_BOUND = 0.5 / SCALE      # largest difference per weight after one round, if nothing was clipped

@dataclass(frozen=True)
class TrainingHistory:
    losses: tuple[float, ...]     # mean loss over the samples: before the first round, then after each completed round
    correct: tuple[int, ...]      # how many samples the model classifies correctly, at the same moments
    weights: tuple                # (W1, b1, W2, b2) after the last completed round
    completed_rounds: int

mean_loss(weights, samples) -> float
count_correct(weights, samples) -> int
plain_round(weights, learning_rate, samples, *, local_steps=1) -> tuple
train_plain(weights, learning_rate, samples, rounds, *, local_steps=1) -> TrainingHistory
check_rounds(models, learning_rate, samples, *, local_steps=1) -> RoundCheck
weights_from_sums(weights, raw_sums, counts) -> list[tuple]
history_from_sums(weights, raw_sums, samples, counts=None) -> TrainingHistory
train_secure(server, clients, samples, rounds, *, first_round=0) -> TrainingHistory
max_difference(weights_a, weights_b) -> float
```

- `weights` is always the tuple `(W1, b1, W2, b2)`. `samples` is a dict id -> `(x, label)`. No function changes its arguments.
- `mean_loss` is the mean of `model.loss` over the samples. `count_correct` counts the samples whose largest output is at the position of their label.
- `plain_round` is one round of federated averaging with no protection, in float64: the new weights are `unflatten(flatten(weights) + mean of compute_update(...) over the samples)`.
- `train_plain` repeats `plain_round`. `losses` and `correct` have `rounds + 1` entries.
- `weights_from_sums` does what the server does with each sum (`flatten(weights) + decode_sum(raw_sum) / count`) and returns the weights after each sum, so the list is as long as `raw_sums`. `history_from_sums` builds a `TrainingHistory` from them.
- `train_secure` runs `rounds` rounds with `local.run_round`, numbered from `first_round`, and calls `server.apply_result()` after each completed round. It stops at the first round that does not complete. `ValueError` if `rounds < 1`.
- `max_difference` is the largest absolute difference over all weights.

**Property (tested).** If both start a round from the same weights and no element of an update is clipped, the weights after a protected round and after `plain_round` differ by at most `ROUNDING_BOUND` per weight (plus float rounding, far below it): each client rounds each element by at most `0.5 / SCALE`, and the average of such errors is no larger, for any number of clients. Over many rounds the two runs drift apart slowly, because each starts the next round from slightly different weights; with the default settings the difference stays below `1e-5` after 40 rounds. With more local steps it can be larger, so the check is made for each round alone (`check_rounds`, see "Local steps").

## Training as real processes

```python
@dataclass(frozen=True)
class TrainingResult:
    secure: TrainingHistory           # from the sums the server process produced
    plain: TrainingHistory            # federated averaging with no protection, same start and samples
    difference: float                 # max_difference of the two final weights; for information
    rounds_requested: int
    check: RoundCheck                 # every round compared alone, see "Local steps"

demo.run_training(home, passwords, rounds, *, learning_rate=0.1, local_steps=1, seed=0,
                  python=sys.executable, timeout=None, echo=None) -> TrainingResult
```

- It reads the cohort from the roster in `home`, starts one `run_server.py` (`--clients`, `--rounds`, `--seed`, `--learning-rate`, `--dump`) and one `run_client.py` process per client (`client_options` holds an empty list for each), exactly as `run_scenario` does, with both defences on and no attack. Only the server dumps (the sums); **the clients are started without `--dump`, so no unmasked update is written anywhere**. It loads `sum-round<R>.npy` for `R = 0 .. rounds-1`, rebuilds the weights with `history_from_sums` starting from `model.init_weights(seed)`, and computes the plain run with `train_plain` on the `data.default_sample` of each client.
- `timeout=None` means `30 + 3 * rounds` seconds. Failures and cleanup are as for `run_scenario` (`DemoError`; child processes stopped; temporary directory removed).
- `scripts/run_training.py [--home DIR] [--same-password] [--rounds 20] [--learning-rate 0.1] [--local-steps 1] [--seed 0] [--plot FILE]`: asks for the passwords like `run_demo.py`, calls `run_training`, and prints a table with one line per round (round, loss of the protected run, loss of the plain run, samples classified correctly), then the largest difference between the two final models, the largest error of a single round next to its bound, and the largest value of an update next to `CLIP`. With `--plot FILE` it also writes a picture of the two loss curves with matplotlib (imported only then); the file must not lie inside the repository, and its ending must name a picture format that matplotlib can write. The file name is checked before the run. Then the number of clients is read from the roster and printed, then the passwords are read. Exit status 0 if all rounds completed and `check.ok`, else 1.

# Module Interfaces: Local Steps

Design sections 2, 5, 8 and 9. The default is one step everywhere, with the same bytes as without this part.

```python
# params.py
DEFAULT_LOCAL_STEPS = 1            # what an honest server asks for unless told otherwise
MAX_LOCAL_STEPS = 10               # DS-1: the limit that every client has built in
largest_training_value(steps) -> int   # bound on every value in the training (design section 9)

# roundmsg.py
RoundMessage.local_steps: int      # last field, without a default, so that nobody can forget it

# model.py
compute_update(W1, b1, W2, b2, learning_rate, x, label, *, local_steps=1) -> numpy.ndarray

# training.py
@dataclass(frozen=True)
class RoundCheck:
    largest_error: float           # largest difference of a weight between a protected and a plain round
    largest_update: float          # largest absolute value of an update before clipping
    ok: bool                       # a property: largest_error <= ROUNDING_BOUND + FLOAT_TOLERANCE
check_local_steps(local_steps) -> None   # ValueError outside 1 to MAX_LOCAL_STEPS; for the scripts and demo.py
FLOAT_TOLERANCE = 1e-12            # float64 rounding of weights, far below ROUNDING_BOUND (3e-8)
```

- **Who checks what.** `parse` refuses a number outside 1 to `MAX_LOCAL_STEPS` with a `ProtocolError` and returns the number in the message. `encode` and `Server` accept every unsigned 32-bit integer, because a malicious server may send anything and the tests need that; other values are a `ValueError`. The three scripts refuse a number outside the limits first, before a password is asked for. `compute_update` raises `ValueError` below 1.
- `compute_update` repeats the step as in design section 9. The first step is computed exactly as without the extension.
- `MaliciousServer` changes only the fields that belong to its attack in the honest message, so every client gets the same number of steps.
- `check_rounds(models, ...)` takes the protected model before the first round and after each completed one, and compares each with `plain_round` of the one before. With fewer than two models the errors are 0 and `ok` is `True`; the caller reports missing rounds itself.
- `run_scenario` and `run_training` raise `ValueError` for a number outside the limits, before any process starts, and give it to the server process with `--local-steps`; clients learn it only from the round message. `run_training` uses the same number for the plain run. `run_demo.py` and `run_training.py` print it when it is not 1. `run_client.py`, `show_round.py`, `run_web.py` and `build_site.py` have no such option: the views show rounds with one step.

# Module Interfaces: Signed Round Messages and Evidence

Design section 12a. Everything here is off by default: a `Client` without `server_key` and a `Server` without `signing_key` behave exactly as described above, byte for byte.

## params.py and kex.py (additions)

```python
SERVER_ID = 0                                  # the id field of the server's key file
LABEL_MODEL = b"secagg/model/v1"               # signed round message
EVIDENCE_MAGIC = b"SECAGG-EV-v1"               # 12 bytes

kex.advert_public_value(body: bytes) -> bytes  # the 384 bytes of the DH public value in a KEY_ADVERT body;
                                               # ProtocolError unless len(body) == 777. No signature check.
```

## evidence.py

```python
SIGNED_FINGERPRINT_BYTES = FINGERPRINT_BYTES + SIG_BYTES    # 841
STATEMENT_BYTES = 1 + HASH_BYTES + SIG_BYTES + SIG_BYTES    # 801
EVIDENCE_BYTES = 12 + 8 + HASH_BYTES + 2 * STATEMENT_BYTES  # 1,654

model_signed_bytes(round_no, t, h) -> bytes        # LABEL_MODEL ‖ r (8) ‖ T ‖ h ; ValueError for a bad round or lengths
sign_model(round_no, t, h, server_signing_key) -> bytes          # 384 bytes
verify_model(round_no, t, h, signature, server_public_key) -> bool   # False for any invalid input, never raises for bytes of any length

@dataclass(frozen=True)
class Statement:
    client_id: int
    h: bytes
    client_signature: bytes      # the client's signature of its FINGERPRINT (design section 6, step 3)
    server_signature: bytes      # the server's signature on (r, T, h)

@dataclass(frozen=True)
class Evidence:
    round_no: int
    t: bytes
    first: Statement
    second: Statement
    def encode(self) -> bytes    # the 1,654 bytes of design section 12a

parse_evidence(data: bytes) -> Evidence     # ProtocolError: wrong length, wrong magic, a client id outside 1..MAX_CLIENTS
verify_evidence(evidence, server_public_key, roster) -> bool
find_evidence(round_no, own_id, entries, server_public_key, roster) -> Evidence | None
```

- `verify_evidence` is `True` only if both client ids are in the roster, the two ids differ, the two `h` differ, each client signature verifies with that client's roster key over `fingerprint_signed_bytes(r, id, h, T)`, and each server signature verifies over `model_signed_bytes(r, T, h)`. It never raises for an `Evidence` object whose fields are bytes and integers.
- `find_evidence`: `entries` is a list of exactly `n` pairs, `n` from the roster, `(fingerprint body of 457 bytes, server signature of 384 bytes)`, position `k` (from 0) belonging to client `k + 1`; `ValueError` otherwise. The entry at the caller's own position is taken as its own statement. The client does not pass the bytes it received at that position: it passes the fingerprint it made itself and the server signature it received with the round message, so a server that damages that entry in the list cannot spoil the record. The function looks at the other positions in ascending order and returns the evidence built from the own statement (as `first`) and the first entry (as `second`) for which `verify_evidence` holds and whose round, id and `T` fields equal `round_no`, its position and the own `T`. `None` if there is none. It never raises because of the contents of the entries.

## server.py and client.py (additions)

```python
Server(weights, learning_rate, *, cohort=Cohort(DEFAULT_CLIENTS), expect_fingerprints=True, signing_key=None, local_steps=DEFAULT_LOCAL_STEPS)
MaliciousServer(weights, learning_rate, target_id, *, variant="suppression", **options)      # signing_key included
Client(client_id, signing_key, roster, sample, *, defence_a=True, defence_b=True, server_key=None)
```

- **Server with `signing_key`** (an RSA private key): when all adverts have arrived it computes `T = key_list_hash(r, {c: advert_public_value(advert of c)}, cohort)`, and the `ROUND_MSG` body for client `c` is `m ‖ sign_model(r, T, SHA-256(m), signing_key)` with `m = round_message_for(c)`. In `WAIT_FINGERPRINTS` it expects `FINGERPRINT` bodies of 841 bytes (457 is then a failed check) and relays them unchanged; `FINGERPRINT_LIST` is their concatenation in id order. `MaliciousServer` inherits this, so it signs each of the different messages it sends.
- **Client with `server_key`** (an RSA public key; `ValueError` if it is not one):
  - `ROUND_MSG` must be `roundmsg_bytes(cohort) + 384` bytes (204,040). All but the last 384 are the round message (hashed and parsed as before, in that order). The rest must satisfy `verify_model(r, T, h, signature, server_key)`. Any failure aborts the round as usual.
  - With defence B on, the `FINGERPRINT` it sends is `make_fingerprint(...) ‖ the server signature it received` (841 bytes).
  - `FINGERPRINT_LIST` must be `n × 841` bytes. The client splits it into `n` entries, calls `find_evidence` and stores what it returns in the attribute `evidence`, and only then runs `check_fingerprint_list` on the 457-byte parts joined together, exactly as before (DS-16: the result of `find_evidence` changes no decision).
  - `find_evidence` is called inside a guard that catches every exception: whatever happens there, the decisions of the client stay the same (DS-16).
  - New attribute `evidence`: `None`, or the `Evidence` found in the current or most recent round. It is set to `None` when a round starts. It is not a round secret and is kept after an abort.
  - With defence B off the signature on the round message is still required and checked; there is no fingerprint step and so no evidence.
- A client without `server_key` that receives a signed round message aborts (wrong length), and a client with `server_key` aborts on an unsigned one. The server never tells a client which mode to use (DS-1).

## Keys on disk and scripts (additions)

```python
enrol.server_key_path(home) -> Path            # home / "server.key"
enrol.server_public_path(home) -> Path         # home / "server.pub"
enrol.create_keys(home, passwords, *, overwrite=False) -> Roster
enrol.load_server_key(home, password) -> RSAPrivateKey
enrol.load_server_public_key(home) -> RSAPublicKey
enrol.load_roster(home) -> Roster               # the roster alone, with the directory check; used where no private key is needed
```

- `keystore.save_key_file` and `load_key_file` accept the ids 1 to `MAX_CLIENTS` and `SERVER_ID` (0). Whether a client belongs to the cohort is the roster's matter.
- `create_keys`: if `passwords` also holds the key `SERVER_ID`, it creates the server's key as well: `server.key` (the key file format of design section 3 with id 0, mode 0600) and `server.pub` (the public key as DER `SubjectPublicKeyInfo`, the same encoding as a roster entry before base64). `passwords` must hold exactly the ids 1..n, or exactly 0..n. The existence check and the all-or-nothing preparation cover these two files too. The server's public key must differ from every client key.
- `load_server_key`: `KeyFileError` on any failure, including a key that does not match `server.pub`. `load_server_public_key`: `KeyFileError` if the file is missing or is not an RSA-3072 public key. Both apply the directory check of `load_identity`.
- `scripts/setup_keys.py --server-key`: also asks for the server's password (the last line on standard input; with `--same-password` the one password is used for it too) and passes it as `passwords[0]`.
- `scripts/run_server.py --signed`: reads the server's password (getpass on a terminal, else one line from standard input), loads the key with `load_server_key` and passes it as `signing_key`.
- `scripts/run_client.py --signed [--evidence DIR]`: loads `server.pub` and passes it as `server_key`. With `--evidence DIR`, when a round ends with `client.evidence` set it writes `evidence.encode()` to `DIR/evidence-client<N>-round<R>.bin`. `--evidence` without `--signed` is a usage error.
- `scripts/verify_evidence.py FILE [--home DIR]`: reads the record, loads the roster and `server.pub` from the home directory (no password is needed: only public keys are used), and prints the round, the two clients, the first 16 hex digits of each fingerprint, and the verdict. Exit status 0 if `verify_evidence` holds, 1 if not or if the file cannot be read.
- `Scenario` gets a field `signed: bool` (default `False`) and `ScenarioResult` a field `evidence_records: int | None` (how many clients wrote a record that `verify_evidence` accepts; `None` for a scenario that is not signed). Two more scenarios: `honest-signed` (no attack, both defences, signed: completed, true sum, 0 records) and `attack-evidence` (suppression, both defences, signed: not completed, 0 uploads, one valid record from each client). For a signed scenario `passwords` must also hold `passwords[0]`, the server's password (`ValueError` if it is missing), and the server process gets it through standard input. `passwords[0]` is accepted and ignored by scenarios that are not signed. `run_demo.py` runs these two only when they are named with `--scenario`, and asks for the server's password (the last line on standard input) only then; it then prints how many records were written and verified.

# Module Interfaces: a View of One Round

A way to **see** the messages of a round: who sends what to whom, in which order, and how many bytes. It runs one round in one process (`local.run_round`) with signing keys made in memory, so it needs no key files and no password. It is a tool for looking, not part of the protocol. It shows five clients, like the web site: `trace.py`, `replay.py` and `site.py` use `Cohort(DEFAULT_CLIENTS)`.

## trace.py

```python
@dataclass(frozen=True)
class Step:
    sender: str            # "server", "client1" .. "client5", or "clients" / "server" for a group
    receiver: str          # the same names; "clients" when the server sent the same kind of message to all five
    message: str           # the MsgType name, for example "KEY_ADVERT"
    size: int              # body length in bytes of one message
    count: int             # how many messages this step stands for (1 or 5)
    same_bytes: bool | None   # for a server-to-all step: whether all five bodies were identical; None otherwise

@dataclass(frozen=True)
class Playback:            # one scenario, run in this process
    outcome: RoundOutcome  # of the last round
    steps: list[Step]      # of the last round
    sums: list             # raw sum of every round, None for an aborted one
    updates: list[dict]    # for every round: client id -> encoded update
    round_messages: dict[int, bytes]   # client id -> the round message it got in the last round, without a signature
    evidence: int | None   # valid evidence records; None if the scenario is not signed

play_scenario(scenario: str, *, target_id=1, seed=0) -> Playback
play_scenario_with(cohort, scenario: str, *, target_id=1, seed=0) -> Playback   # for the tests
traced_round(scenario: str, *, target_id=1, seed=0) -> tuple[RoundOutcome, list[Step]]   # outcome and steps of play_scenario
group_steps(transcript, bodies=None, *, cohort=VIEW_COHORT) -> list[Step]
format_steps(steps) -> str
steps_to_svg(steps, title: str) -> str
```

- `play_scenario` takes a scenario name of `scenarios.SCENARIOS`, generates five client signing keys (and a server key for a signed scenario) in memory, builds the server (`attack.build_server`, weights `model.init_weights(seed)`, learning rate 0.1) and the five clients with `data.default_sample`, runs round 0 with `local.run_round`, and returns the outcome and the grouped steps. `ValueError` for an unknown scenario or a target outside 1..5.
- `play_scenario_with` does the same for another number of clients; `play_scenario` is `play_scenario_with(VIEW_COHORT, ...)`, with `VIEW_COHORT = Cohort(5)`. It is for the tests, which run every scenario for every number it is defined for. `ValueError` also for a scenario that is not defined for `cohort.n` (`Scenario.check_cohort`). The views of section 12c never call it.
- `group_steps` turns the transcript of `run_round` (tuples of sender, receiver, type, body length) into steps: consecutive messages of the same type from the server to the five clients become one step with `count == 5` and receiver `"clients"`; consecutive messages of the same type from the five clients to the server become one step with sender `"clients"`. The server sends `KEY_LIST` and `ROUND_MSG` client by client, so these ten messages alternate in the transcript: within one unbroken run of server-to-client messages the function groups by type, in the order in which each type first appears, so the result is one `KEY_LIST` step and then one `ROUND_MSG` step. Everything else stays a step with `count == 1`. `same_bytes` is filled only when the bodies are known: `traced_round` records them with the `tamper` hook of `run_round` (it returns every body unchanged) and passes a list `bodies` aligned with the server-to-client messages; without `bodies` it is `None`. Of a `ROUND_MSG`, `traced_round` records only the round message itself (the first 203,656 bytes): the server's signature of a signed scenario differs for every client even when the server is honest, because RSA-PSS signatures are randomised.
- `format_steps` gives a plain text table, one line per step: a running number, sender, an arrow, receiver, message name, size, and for a server-to-all step the note `same for all` or `DIFFERENT per client`. No colour codes.
- `steps_to_svg` gives a complete SVG document (a string starting with `<svg` and containing `xmlns="http://www.w3.org/2000/svg"`): six vertical lifelines (server, client 1..5), one horizontal arrow per step from sender to receiver in order from top to bottom (a group step is drawn as arrows between the server and all five clients on one row), each row labelled with the message name and size, and a step with `same_bytes is False` drawn in a second colour with the label `different per client`. The title is at the top. Text is escaped for XML. The picture uses only plain SVG elements (`line`, `text`, `rect`, `polygon`/`path`), fixed fonts and sizes, and no script, so it shows on a web page as it is.

## scripts/show_round.py

`scripts/show_round.py [--scenario NAME] [--target N] [--svg FILE]`: runs `traced_round` (default scenario `honest`), prints the table of `format_steps` and one line with the outcome (completed or aborted, number of uploads), and with `--svg FILE` writes the picture. It reads no key file and asks for no password. Exit status 0; 1 with a one-line message for an unknown scenario or a file that cannot be written.

The repository holds two pictures made with it, `docs/figures/honest-round.svg` and `docs/figures/attack-defence-b.svg`, shown in the README.

# Module Interfaces: the Web Site

Design section 12c.

## replay.py

```python
catalogue() -> list[dict]                       # name, title, group and settings of every scenario
replay(scenario: str, target_id: int = 1) -> dict   # runs the scenario and describes it for the page
```

Both return only what `json.dumps` accepts. `replay` raises `ValueError` for an unknown scenario or target. Its keys:

| Key | Content |
|---|---|
| `scenario`, `target` | the entry of `catalogue()` and the attacked client |
| `steps` | the messages: `message`, `from_server`, `clients` (ids), `size` in bytes, `same` (`true`, `false` or `null`, as in `trace.Step`) and `note`, one or two sentences for the reader. Neighbouring single messages of one kind are one step |
| `clients` | for each client: `id`, `image` (784 values from 0 to 1), `upload` (the first 784 numbers of its masked update as grey values from 0 to 255, or `null` if the server got none), `state` (`uploaded`, `left out` if it did upload but the server had gone on without it, `stopped` or `lost`), `rigged` (it got another round message than the target; false for every client in `same-model`) |
| `pairs` | the ten pairs of clients: `clients` and `state`: `cancel`, `remain` (defence A bound the two masks to different messages) or `removed` (one of the two is not in the sum and recovery took the masks off) or `none` (there is no sum) |
| `result` | the fields of `ScenarioResult` without the picture, and `as_expected` |
| `rebuilt` | what the attack's reconstruction gives, 784 values cut to 0 to 1, or `null` without an attack or a sum |
| `conclusion` | one or two sentences on what the server has learned |

## site.py

```python
PAGE_DIRECTORY                          # web/dist/, written by npm run build
ROUNDS: dict[str, tuple[str, int]]      # "rounds/attack-3.json" -> ("attack", 3); 67 names
INDEX = "rounds/index.json"
files() -> dict[str, str]                           # name of a built file -> its content type
index(recorded: str | None = None) -> dict          # {"recorded": day or None, "scenarios": catalogue()}
record_site(directory: Path, recorded: str) -> None # runs all rounds, writes the site as plain files
```

A scenario with an attack has a round for each of the five targets, any other one a round with target 1. `files` raises `ValueError` if the pages are not built. `record_site` does too, before any round runs. It also raises `ValueError` and writes nothing if a round does not end as the design predicts, and `FileExistsError` if the directory exists.

## webserver.py

```python
create_server(port: int) -> ThreadingHTTPServer     # bound to 127.0.0.1; port 0 picks a free one
policy(name: str) -> str                            # the content security policy of an answer
page_url(server) -> str
```

| Path | Answer |
|---|---|
| `/` | the first page, `index.html` |
| `/` and a name of `files()`, as it was when the server started | that file |
| `/rounds/index.json` | `index()` as JSON |
| `/` and a name of `ROUNDS` | `replay` of that scenario and target as JSON: a new round for every request |

Status 403 with `{"error": ...}` for a foreign `Host` or another site, 404 for any other path, 501 for any method but GET. A query is ignored. A browser that leaves before its answer is not reported as an error, and no round is started for it. Rules DS-25 and DS-26.

## scripts/run_web.py

`scripts/run_web.py [--port 8000] [--open]`: prints the address of the site and serves it until Ctrl-C, which ends it with status 0. `--open` also opens the browser. Status 1 with a one-line message if the port is taken or not a port, or if the pages are not built.

## scripts/build_site.py

`scripts/build_site.py DIRECTORY`: `record_site` with today's date, about one minute. Status 1 with a one-line message if the directory exists, the pages are not built or a round is wrong. `.github/workflows/site.yml` runs it for every push to the main branch and publishes the result with GitHub Pages.

# Module Interfaces: the Same Model for Everyone

Design section 12d. It adds an attacking server, a scenario and the code that judges and shows it. The protocol, the clients and the honest server do not change.

## attack.py (additions)

```python
SAME_MODEL = "same_model"           # the attack name; build_server and run_server.py --attack accept it
SAME_MODEL_SEED = 0                  # the seed of the projection w; published, not secret

same_model_weights(seed=SAME_MODEL_SEED) -> (W1, b1, W2, b2)    # the rigged model of section 12d, float64
bin_thresholds() -> numpy.ndarray                               # c_0 < ... < c_31, shape (N_HIDDEN,)
client_bin(x, seed=SAME_MODEL_SEED) -> int                      # -1 if w·x <= c_0, else the largest k with w·x > c_k

class SameModelServer(Server):
    def __init__(self, weights, learning_rate, target_id, *, seed=SAME_MODEL_SEED, **options)
    def round_message_for(self, client_id: int) -> bytes      # the same bytes for every client

rebuild_images(update, learning_rate) -> dict[int, numpy.ndarray]   # bin -> image, shape (784,)
```

- `same_model_weights` returns the arrays exactly as section 12d gives them: every row of `W1` is `w = r / sqrt(196)` with `r = numpy.random.default_rng(seed).standard_normal(784)`; `b1 = -bin_thresholds()`; every column of `W2` is `numpy.linspace(-1, 1, 10)`; `b2` is zero. `bin_thresholds()[k]` is `statistics.NormalDist().inv_cdf((k + 1) / 33)`. The arrays pass every check of the round message (DS-15). `client_bin` computes `w·x` as `(W1 @ x)[0]` of these arrays, the same product as the client.
- `SameModelServer` keeps the honest learning rate and number of local steps and replaces only the four weight arrays in the honest message. It ignores the weights it was given and never changes its rigged model, so every round of a run sends the same one. The target is checked against the cohort like that of `MaliciousServer`; it changes no message. With a signing key it signs its one message as the honest server does.
- `rebuild_images(update, learning_rate)` takes `update = decode_sum(raw_sum)`. It splits `-update / learning_rate` into `gW1` and `gb1` and, for `j = 0 .. 30`, takes the difference of the rows `j` and `j + 1`; for `j = 31` the row itself. A bin whose difference in `b1` is exactly zero is left out. The image of bin `j` is the difference in `W1` divided by the difference in `b1`. `ValueError` if the learning rate is 0.
- `build_server(..., attack=SAME_MODEL)` returns `SameModelServer(weights, learning_rate, target_id, recovery=recovery, **options)`, before the branch for `VARIANTS`. `run_server.py --attack` accepts `same_model` besides the old choices; it works with every other option, recovery and signing included. `--seed` keeps its meaning (the honest starting weights) and does not change `SAME_MODEL_SEED`.

## scenarios.py (additions)

```python
SCENARIOS["same-model"] = Scenario(
    "Same rigged model for everyone, both defences", SAME_MODEL, True, True)   # the last entry
```

It is defined for 3 to 7 clients. The catalogue of the web page puts it in a fourth group, `"A limit of both defences"`, after the other groups.

## results.py (additions)

```python
ScenarioResult.images_rebuilt: tuple[int, ...] | None = None    # clients whose image is among the rebuilt ones
ScenarioResult.images_expected: tuple[int, ...] | None = None   # see below; None for more than one step
compare(name, target_id, uploads, survivors, sums, updates, cohort, *, local_steps)   # local_steps required
```

- Both new fields stay `None` for every other scenario. `local_steps` becomes a required keyword so that no caller can check a run of several steps as one of one step; `demo.py`, `replay.py` and the tests pass it.
- For `SAME_MODEL`, `compare` does not call `_compare_with_target`, so `sum_equals_target_update` stays `None` (no sum here equals one update). It computes `rebuild_images(decode_sum(raw_sum), LEARNING_RATE)`. A client counts in `images_rebuilt` if one of these images has a largest pixel error of at most `MAX_RECONSTRUCTION_ERROR` against its sample.
- `images_expected`, with one local step only: only the clients with an update count; first drop every client whose own encoded update is zero at the position of `b1[0]` (this covers `client_bin < 0` and the case `g = 0` of section 12d); the expected clients are those of the rest that no other client of the rest shares a bin with. It is computed from the clients' own samples and updates, which the demonstration knows and the server does not.
- `reconstructed` is the image of the target's bin, `rebuild_images(...).get(client_bin(x_target))`, and `reconstruction_error` its largest pixel error against the target's sample. Both are `None` if the target is below `c_0` or its bin was left out. When the target shares its bin, the mixture is shown and its error is large. (The comment of the field becomes: "largest pixel error of the image shown; None if there is none".)
- `as_expected` checks `SAME_MODEL` **before** the branch for an attack with defence B: true when the round completed, `uploads == n`, the sum is the true sum, no evidence record was written if the scenario is signed, and, when `images_expected is not None`, `images_rebuilt == images_expected`. With more steps the images are reported, not checked.

## demo.py, run_demo.py, replay.py and the web page (additions)

- `run_demo.py`: `what_the_server_sent` says `the same rigged model to all n clients`; `verdict` gives `limit shown` for `SAME_MODEL` as for `DIFFERENCE`; `print_result` adds the line `Images rebuilt:               clients 1, 2, 4 (expected 1, 2, 4)` (with more steps: `(not checked with several steps)`), and prints the target's bin image beside its real image when there is one, under the label `client T's bin`, followed by `, a mixture` when its error is above `MAX_RECONSTRUCTION_ERROR`. The scenario runs only when it is named with `--scenario`.
- `replay`: for `same-model` only, `rebuilt` is `result.reconstructed` cut to 0 to 1 and rounded to 3 decimals like the other pictures, or `null`; every other scenario keeps its present `rebuilt`. `rigged` stays as defined (another message than the target), so it is false for every client here and the stage marks no message as different, which is true. The page gives the badge `rigged model` with the warning icon to every client of `same-model` after `ROUND_MSG`, from the scenario's attack name. The `ROUND_MSG` step has the note "Every client receives the same model, so the fingerprints agree. The model is rigged: its hidden units sort the clients by one number computed from their image." `result` gains the keys `images_rebuilt` and `images_expected` (lists or `null`) for every scenario. The new branch of `_conclusion` comes before the branch `settings.attack is not None`. The conclusion is: "Both defences passed, because every client received the same model. The sum is correct, and the server has still rebuilt the images of k of the n clients from it." followed by "Client T's image is among them." or "Client T shares its bin, so its picture is a mixture." or "Client T left no image."
- The page: `round.isFound` is also true when `result.images_rebuilt` contains the target; then the outcome is `the image of client T` with the eye icon, as a warning. When `images_rebuilt` is not empty but does not contain the target, the outcome is `other clients' images`, with the eye icon, as a warning. When no image was rebuilt, the outcome is `no single image` with the shield icon. `facts()` gets the row `Images rebuilt`, written as `3 of 5`, shown only when the value is not `null`.
- `site.ROUNDS` gets the five rounds `rounds/same-model-1.json` to `-5.json`, so it has 67 names.
- `tests/test_five_clients_unchanged.py` keeps the recording of the 18 old scenarios unchanged. It compares every recorded scenario, and its check of completeness becomes: the recorded names are exactly the scenarios except `same-model`, and its `--record` path records only those.
- Tests that change with this: `test_replay.py` (the exact set of `result` keys gains two), `test_demo.py` (a stand-in for `compare` must accept the keyword `local_steps`), `test_site.py` (67 rounds), the scenario sets in `test_demo.py`, and every test that calls `compare`.

# Module Interfaces: Dropout Recovery

Design section 12b. Everything here is off by default. A `Client` and a `Server` without `recovery` behave exactly as described above, byte for byte.

## params.py, wire.py and kex.py (additions)

```python
SEED_BYTES = 32
SHARE_BYTES = 384
RECOVERY_WAIT_SECONDS = 30.0           # how long a client waits after its upload
LABEL_KEX2, LABEL_KEYS2, LABEL_SHARE, LABEL_SELF, LABEL_ALIVE
    # b"secagg/kex2/v1", b"secagg/keys2/v1", b"secagg/share/v1", b"secagg/self/v1", b"secagg/alive/v1"

MsgType.SHARES = 10, SHARE_LIST = 11, SURVIVORS = 12, SURVIVOR_SIG = 13, UNMASK_REQUEST = 14, UNMASK_SHARES = 15

kex.decode_public_value(pub: bytes) -> int     # 384 bytes, 2 <= value <= p-2; ProtocolError otherwise
```

## shamir.py

```python
split(secret: int, cohort) -> dict[int, bytes]   # client id -> share, 384 bytes. ValueError unless 0 <= secret < q
check_share(share: bytes) -> int               # ProtocolError unless 384 bytes and below q
combine(shares: dict[int, bytes], cohort) -> int   # shares by client id
```

- `split` draws `cohort.threshold - 1` coefficients with `secrets.randbelow(q)`, zero included. The share of client `j` is the value of the polynomial at `j`.
- `combine`: `ValueError` for fewer than `cohort.threshold` shares or an id outside the cohort. `ProtocolError` for a share that `check_share` refuses, and if a further share is not on the polynomial of the first `cohort.threshold` ones (DS-22). With exactly that many shares there is nothing to compare: the caller must check the secret.

## recovery.py

```python
ADVERT2_BYTES = 1161
PAIR_BYTES = 768               # share of x_i ‖ share of b_i
SHARE_ENTRY_BYTES = 796
NO_SIGNATURE = bytes(384)
shares_bytes(cohort), share_list_bytes(cohort), survivors_bytes(cohort), survivor_sig_bytes(cohort),
unmask_request_bytes(cohort), unmask_shares_bytes(cohort) -> int      # the table of design section 4

# step 1
advert2_signed_bytes(round_no, client_id, pub, cpub) -> bytes
make_advert2(round_no, client_id, mask_key, channel_key, signing_key) -> bytes        # the KEY_ADVERT body
advert2_public_values(body) -> tuple[bytes, bytes]       # (pub, cpub); ProtocolError on a wrong length; no signature check
check_key_list2(body, round_no, own_id, own_advert, roster) -> tuple[dict, dict]      # (pubs, cpubs) by id
key_list_hash2(round_no, pubs, cpubs, cohort) -> bytes   # T

# step 1b
derive_channel_key(secret, round_no, sender, receiver) -> bytes
seal_pair(channel_key, round_no, sender, receiver, t, pair) -> bytes                  # one entry
open_pair(channel_key, round_no, sender, receiver, t, entry) -> bytes                 # the 768 bytes
share_secrets(mask_key, seed, cohort) -> dict[int, bytes]   # the pair for each client, the own one included
seal_shares(round_no, own_id, pairs, channel_key, cpubs, t, cohort) -> bytes          # the SHARES body
build_share_lists(round_no, bodies, cohort) -> dict[int, bytes]   # server: the SHARES bodies -> the SHARE_LIST body of each client
open_share_list(body, round_no, own_id, channel_key, cpubs, t, cohort) -> dict[int, bytes]   # the pairs of the others

# step 4
self_mask(seed, round_no, client_id) -> numpy.ndarray    # uint32, shape (D,)

# step 5
pack_flags(survivors, cohort) -> bytes
survivors_of(flags) -> tuple[int, ...]                   # position k (from 0) belongs to client k + 1
check_survivors(body, round_no, own_id, cohort) -> bytes # the flags
survivor_signed_bytes(round_no, t, flags) -> bytes       # ValueError unless there are MIN_CLIENTS to MAX_CLIENTS flags
sign_survivors(round_no, t, flags, signing_key) -> bytes
make_survivor_sig(round_no, client_id, flags, signature) -> bytes                     # the SURVIVOR_SIG body

# step 6
make_unmask_request(round_no, flags, signatures: dict[int, bytes], cohort) -> bytes   # zeros where there is no signature
check_unmask_request(body, round_no, own_id, flags, own_signature, t, roster) -> None
release_shares(round_no, own_id, flags, held: dict[int, bytes], cohort) -> bytes      # the UNMASK_SHARES body

# step 7, server
rebuild_seed(shares, cohort) -> bytes                    # 32 bytes
rebuild_exponent(shares, pub, cohort) -> int
secret_from_exponent(x, peer_pub) -> bytes               # 384 bytes, as kex.shared_secret gives them
remove_masks(masked_sum, round_no, flags, released, pubs, fingerprints, cohort) -> numpy.ndarray
```

- A received value that breaks a rule of section 12b raises `ProtocolError`; a bad argument of the caller's own raises `ValueError`.
- The functions outside `recovery.py` that need the number in the same way: `kex.key_list_hash(round_no, pubs, cohort)`, `masks.apply_masks(q, own_id, masks, cohort)`, `roundmsg.encode(msg, cohort)`, `roundmsg.parse(data, expected_round, cohort)`, `roundmsg.roundmsg_bytes(cohort)`.
- `check_key_list2` applies the rules of `kex.check_key_list` to both public values of each entry.
- `open_share_list` also refuses a decrypted share that is not below `q`.
- `check_unmask_request` raises unless the round and the flags are the caller's own, the caller's slot holds exactly `own_signature`, every slot that is not all zeros belongs to a client whose flag is 1 and verifies under the roster key of its position over `survivor_signed_bytes(round_no, t, flags)`, and at least `roster.cohort.threshold` slots do. `ProtocolError` comes from `secagg.errors`.
- `remove_masks`: `released` maps the id of each client that answered to its `UNMASK_SHARES` body (at least the threshold), `pubs` gives the mask public value of every client, and `fingerprints[i]` is the `h` in the mask keys of survivor `i`, or `None` without defence A. `ProtocolError` if a rebuilt value fails its check (DS-22).
- **Limit of DS-22.** With exactly as many shares as the threshold, a wrong seed share is noticed only if the rebuilt seed is `2^256` or more. An error that is small as a number can stay below that, for example when the Lagrange coefficient of the damaged share is a whole number. The sum is then wrong and the round completes. Nothing is disclosed by it. A test documents this.

## client.py (additions)

```python
ClientState: WAIT_SHARE_LIST, WAIT_SURVIVORS, WAIT_UNMASK_REQUEST       # besides the five above
Client(client_id, signing_key, roster, sample, *, defence_a=True, defence_b=True, server_key=None, recovery=False)
```

| State | Message | Action | Returns | Next state |
|---|---|---|---|---|
| `IDLE` | `ROUND_START`, `r > last_round` | as above, with two DH keys | `[(KEY_ADVERT, 1,161 bytes)]` | `WAIT_KEY_LIST` |
| `WAIT_KEY_LIST` | `KEY_LIST` | `check_key_list2`; `T`; new seed; split both secrets | `[(SHARES, ...)]` | `WAIT_SHARE_LIST` |
| `WAIT_SHARE_LIST` | `SHARE_LIST` | open all `n - 1` entries (DS-24); erase the channel key | `[]` | `WAIT_ROUND_MSG` |
| `WAIT_ROUND_MSG`, `WAIT_FP_LIST` | as above | as above; the self mask is added to the upload | as above | after the upload `WAIT_SURVIVORS` |
| `WAIT_SURVIVORS` | `SURVIVORS` | `check_survivors`; sign | `[(SURVIVOR_SIG, ...)]` | `WAIT_UNMASK_REQUEST` |
| `WAIT_UNMASK_REQUEST` | `UNMASK_REQUEST` | `check_unmask_request`; release; erase all held shares | `[(UNMASK_SHARES, ...)]` | `WAIT_RESULT` |
| `WAIT_RESULT` | `RESULT` | as above | `[]` | `IDLE` |

Every other message, a failed check, `ABORT` and `on_timeout()` end the round as described above.

New attributes, for reading only:

| Attribute | Meaning |
|---|---|
| `recovery` | as given |
| `survivors` | the ids whose updates are in the sum: with recovery the list this client signed, without it all clients once a round has completed. `None` when a round starts and after an abort |
| `average` | `None`, or `result` divided by the number of survivors, for the last completed round. Also set without recovery |
| `waits_longer` | whether the longer time limit holds for the next message: recovery is on and the state is `WAIT_SURVIVORS`, `WAIT_UNMASK_REQUEST` or `WAIT_RESULT` |

## server.py and attack.py (additions)

```python
ServerState: WAIT_SHARES, WAIT_SURVIVOR_SIGS, WAIT_UNMASK_SHARES        # besides the four above
Server(weights, learning_rate, *, cohort=Cohort(DEFAULT_CLIENTS), expect_fingerprints=True, signing_key=None, recovery=False, expect_defence_a=True, local_steps=DEFAULT_LOCAL_STEPS)
Server.client_gone(client_id) -> PerClient
MaliciousServer(..., **options)                                         # recovery and expect_defence_a included
DifferencingServer(weights, learning_rate, target_id, **options)        # the options of Server without recovery, which is always on
difference_of_sums(first, second) -> numpy.ndarray                      # uint32, modulo 2^32
```

- `expect_defence_a` is the server's own setting, like `expect_fingerprints`. It is used only with recovery: the server derives the mask keys of a missing client itself and must know whether `h` is in them. For each survivor it uses the fingerprint of the round message **it sent to that client**, so a malicious server that sends different messages still removes the right masks of the missing clients.
- New attributes: `recovery`; `active`, the set of clients that still take part in the round; `survivors`, `None` or the ids whose updates are in the sum (all clients after a completed round without recovery; fixed when `SURVIVORS` is sent; `None` after an abort). `apply_result()` divides by `len(survivors)`.

| State | Message from each client | When the step is finished |
|---|---|---|
| `WAIT_ADVERTS` | `KEY_ADVERT`, 1,161 bytes | `KEY_LIST` to all. State `WAIT_SHARES` |
| `WAIT_SHARES` | `SHARES` | to each client its `SHARE_LIST`, then its `ROUND_MSG`. State `WAIT_FINGERPRINTS` or `WAIT_UPDATES` |
| `WAIT_FINGERPRINTS` | `FINGERPRINT` | `FINGERPRINT_LIST` to all. State `WAIT_UPDATES` |
| `WAIT_UPDATES` | `MASKED_UPDATE` | the survivor list is fixed; `ABORT` to every client not in it, `SURVIVORS` to the active ones in it. State `WAIT_SURVIVOR_SIGS` |
| `WAIT_SURVIVOR_SIGS` | `SURVIVOR_SIG`, with the flags the server sent | `UNMASK_REQUEST` to the active clients. State `WAIT_UNMASK_SHARES` |
| `WAIT_UNMASK_SHARES` | `UNMASK_SHARES` | `raw_sum = remove_masks(...)`; `RESULT` to the active clients. State `IDLE` |

- `Client` and `Server` raise `ValueError` for `recovery=True` with a cohort of three (DS-29).
- The first three steps need all clients. The last three finish when every active client has answered, or at a timeout if at least `cohort.threshold` have. As soon as fewer than that many answers are possible the round is aborted.
- `client_gone(client_id)` tells the server that a client has left (its connection is closed). In the last three steps the client is no longer waited for, and what it already sent in this step still counts. In the first three, or without recovery, the round is aborted. For a client that is not active, or in `IDLE`, it does nothing and returns `{}`.
- An `ABORT` of the current round from a client has the same effect as `client_gone` in the last three steps, and aborts the round in the others. **Any other bad message still aborts the whole round in every step.**
- `on_timeout()` in the last three steps: with at least `cohort.threshold` answers, every active client that has not answered is taken out of the round and gets `ABORT` (the design names this only for clients outside the survivor list; the same is done for one that is silent in step 5 or 6), and the step finishes. Otherwise the round is aborted.
- Messages of a client that is no longer active are ignored for the rest of the round, `ABORT` and a late `MASKED_UPDATE` included. `ABORT` for a whole round goes to all clients, as before.
- The server does not verify the signatures it relays in `UNMASK_REQUEST`. The clients do.
- `DifferencingServer` shows the limit of section 12b. Its first round is honest. In every later round it ignores the upload of `target_id` and calls `client_gone` for it. `apply_result()` does nothing, so the model stays the same.

## local.py, net.py and training.py (additions)

```python
run_round(server, clients, round_no, *, tamper=None, dropouts=None, connections_close=True) -> RoundOutcome
RoundOutcome.survivors: tuple[int, ...] | None = None
RoundOutcome.dropped_clients: set[int]                 # the clients that went silent

run_client(client, sock, *, timeout=TIMEOUT_SECONDS, recovery_timeout=RECOVERY_WAIT_SECONDS, stop_before=None, on_event=None) -> bool
RoundReport.survivors: tuple[int, ...] | None = None

```

- `dropouts` maps a client id to a `MsgType`. Just before the client would send its first message of that type it goes silent: neither this message nor a later one is sent, and nothing is delivered to it any more (`tamper` is not called for it). With `connections_close` the server's `client_gone` is called at once; without it the server learns of it only through `on_timeout`. `ValueError` for an id outside the cohort. At the end `on_timeout()` is called on the client object, which erases its round secrets; it does not count in `aborted_clients`.
- With recovery, when no message is left and the server still waits, `run_round` calls `on_timeout()` of the server until its round has ended, and only then that of clients that still wait. `completed` means: the server has a sum, and every client in `server.active` got `RESULT` and did not abort.
- `serve` with a server that has `recovery` on: the deadline and `client_gone` are the same as without it, but the state machine can go on without the client.
- `run_client` uses `recovery_timeout` in place of `timeout` for waiting while `client.waits_longer` is true. `stop_before` is demonstration instrumentation: just before the client would send its first message of this type, it erases its round secrets, closes the connection without a word, and returns `False`.
- `counts` gives the number of updates in each sum. In `history_from_sums`, `None` means one update from the owner of every sample. `ValueError` if the lengths differ.

## scenarios.py, demo.py, trace.py and the scripts (additions)

```python
Scenario.recovery: bool = False
Scenario.lost_before_upload: tuple[int, ...] = ()
Scenario.lost_after_upload: tuple[int, ...] = ()
Scenario.sizes: tuple[int, ...] = (3, 4, 5, 6, 7)       # the numbers of clients for which it is defined
Scenario.check_cohort(cohort) -> None                   # ValueError that names the sizes, for another number
Scenario.rounds -> int                                  # 2 for the attack "difference", else 1
Scenario.expected_survivors(cohort, target_id=1) -> tuple[int, ...]
ScenarioResult.survivors: tuple[int, ...] | None = None # None without recovery and when there is no sum
```

| Scenario | Clients | Settings | Expected |
|---|---|---|---|
| `recovery` | 4 to 7 | nobody missing | true sum of all |
| `recovery-one-missing` | 4 to 7 | client 3 stops before its upload | true sum of the others |
| `recovery-two-missing` | 5 to 7 | clients 2 and 5 stop before their uploads | true sum of the others: 1, 3, 4 with five clients |
| `recovery-three-missing` | 4 to 6 | clients 1, 3, 4 stop before their uploads | aborted, no sum. At most `n - 3` uploads arrive; how many depends on timing |
| `recovery-lost-after-upload` | 4 to 7 | client 4 stops after its upload | true sum of all |
| `recovery-attack-defence-a` | 4 to 7 | suppression, A on, B off | as `attack-defence-a` |
| `recovery-attack-defence-b` | 4 to 7 | suppression, A off, B on | as `attack-defence-b` |
| `recovery-difference` | 4 to 7 | attack `"difference"`, both defences on, two rounds | the limit: the first sum minus the second is the target's update, and its image is rebuilt |

- The scenarios without recovery are defined for 3 to 7 clients. The two scenarios with several missing clients keep their fixed clients, and are offered only where their title is true: with four clients nobody may be missing besides one, and with seven the loss of three is not too many. The tests cover every set of missing clients for every number. `run_demo.py` and `run_scenario` refuse a scenario that is not defined for the cohort, with a message that names the numbers it is for.

- With recovery `sum_equals_true_sum` compares with the sum over `survivors`. For `recovery-difference` the fields describe the second round, and `sum_equals_target_update`, `reconstructed` and `reconstruction_error` refer to the difference of the two sums.
- `run_demo.py` prints the clients in the sum, and `limit shown` instead of `yes` for `recovery-difference`. It counts as an expected result. These scenarios run only when they are named with `--scenario`.
- `run_server.py --recovery [--no-defence-a]`: `--no-defence-a` sets `expect_defence_a=False` and needs `--recovery`. `--attack difference` needs `--recovery`; run it with `--rounds 2`. With `--recovery` it prints one more line for each round, `round <R>: updates in the sum: 1, 2, 4, 5` (or `none`).
- `run_client.py --recovery [--crash before-upload|after-upload]`: `--crash` closes the connection at that point of the first round, like a crashed process, and the script then exits with status 0. This holds only if the crash point was reached; a client that is turned away or never reaches that point follows the general rules (status 1 if no round began). `after-upload` means just before the client signs the survivor list, and needs `--recovery`. `before-upload` also works without it, and then ends the round.
- `traced_round` shows the last round of a scenario. The five `SHARE_LIST` bodies always differ, because each client gets its own shares, so their step has `same_bytes` `None`. Messages to or from fewer than five clients stay single steps.
