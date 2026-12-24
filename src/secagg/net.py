"""The state machines over TCP (design specification, sections 4 and 6).

This module only moves frames between sockets and state machines. Every protocol decision
is made in server.py and client.py (DS-11).

There are no threads. The server waits on all its connections at once and handles one
frame at a time. Sends are blocking, with a time limit. This cannot end in a deadlock,
where the server waits to send to a client that itself waits to send:
- a large message to a client (ROUND_MSG, RESULT) needs that client to be reading. Until
  then it has sent only small frames (KEY_ADVERT, FINGERPRINT), which fit in the socket
  buffers, or its MASKED_UPDATE, which the server has read completely before any RESULT;
- a client sends its large MASKED_UPDATE only after it has read everything the server had
  for it. The only message that can cross it is an ABORT, which fits in the buffers.
"""

import selectors
import socket
import time
from dataclasses import dataclass

import numpy as np

from secagg.client import ClientState
from secagg.errors import ProtocolError
from secagg.params import MAX_CLIENTS, RECOVERY_WAIT_SECONDS, TIMEOUT_SECONDS
from secagg.server import ServerState
from secagg.wire import MsgType, pack_id, recv_frame, send_frame

DISCARD_SECONDS = 0.2  # how long to wait for late frames of an aborted round
MIN_READ_SECONDS = 0.1  # for a frame whose first byte arrived just before the deadline
ACCEPT_PAUSE_SECONDS = 0.05  # after a failed accept, which may fail again at once
MAX_SILENT = 32        # connections without a HELLO; more would only use up open files


@dataclass
class RoundReport:
    """The outcome of one round, as the server saw it."""

    round_no: int
    completed: bool                         # the server produced a sum
    raw_sum: np.ndarray | None
    received_updates: dict[int, np.ndarray]
    abort_reason: str | None
    survivors: tuple[int, ...] | None = None  # whose updates are in the sum


def open_listener(host: str = "127.0.0.1", port: int = 0) -> socket.socket:
    """Return a listening socket. Port 0 lets the system pick a free port."""
    return socket.create_server((host, port))


def connect(host: str, port: int, timeout: float = TIMEOUT_SECONDS) -> socket.socket:
    """Connect to the server. Raises OSError if that fails."""
    sock = socket.create_connection((host, port), timeout)
    try:
        _send_at_once(sock)
        sock.settimeout(None)  # the limit was for connecting; each frame has its own
    except OSError:
        sock.close()
        raise
    return sock


def _send_at_once(sock: socket.socket) -> None:
    """Switch off Nagle's algorithm, which holds back small frames to join them."""
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)


def _no_event(text: str) -> None:
    """Used when the caller does not want to see the events."""


def _wait_readable(connections: dict[int, socket.socket], timeout: float) -> int | None:
    """Return the id of a connection that has something to read, or None after the timeout."""
    with selectors.DefaultSelector() as selector:
        for client_id, sock in connections.items():
            selector.register(sock, selectors.EVENT_READ, client_id)
        ready = selector.select(timeout)
    if not ready:
        return None
    key, _ = ready[0]
    return key.data


# --- server side


def serve(
    server,
    listener: socket.socket,
    rounds: int,
    *,
    first_round: int = 0,
    apply_results: bool = True,
    timeout: float = TIMEOUT_SECONDS,
    on_event=None,
) -> list[RoundReport]:
    """Wait for every client of the server's cohort, run the rounds, return their reports."""
    say = on_event or _no_event
    connections = {}  # client id -> socket; a client whose connection failed is removed
    outcomes = []
    try:
        say(f"waiting for {server.cohort.n} clients")
        _Lobby(listener, connections, timeout, say, server.cohort).wait_for_everybody()
        for round_no in range(first_round, first_round + rounds):
            _run_round(server, connections, round_no, timeout, say)
            completed = server.raw_sum is not None
            outcomes.append(
                RoundReport(
                    round_no=round_no,
                    completed=completed,
                    raw_sum=server.raw_sum,
                    received_updates=dict(server.received_updates),
                    abort_reason=server.abort_reason,
                    survivors=server.survivors,
                )
            )
            if completed:
                say(f"round {round_no}: completed, the server has the sum")
                if apply_results:
                    server.apply_result()
            else:
                say(f"round {round_no}: aborted ({server.abort_reason})")
                _discard_late_frames(connections, timeout, say)
    finally:
        for sock in connections.values():
            sock.close()
    return outcomes


class _Lobby:
    """The wait for the clients of the cohort before the first round.

    A connection that sends nothing only sits in the selector, and is closed when it has not
    said HELLO within `timeout` seconds. At most MAX_SILENT of them are kept: when that many
    are open, every new connection is closed, a real client's included, until one of them
    speaks, leaves or runs out of time. A connection that sends part of a frame delays the
    others by at most the timeout.

    A client stays in the selector after its HELLO. If it leaves before the first round, we
    notice and its id is free again.
    """

    def __init__(self, listener, connections, timeout, say, cohort):
        self.listener = listener
        self.cohort = cohort  # the server's own number of clients (DS-28)
        self.connections = connections  # client id -> socket, filled here
        self.timeout = timeout
        self.say = say
        self.silent = {}  # connected, but no HELLO yet: socket -> the moment its time is up
        self.selector = selectors.DefaultSelector()

    def wait_for_everybody(self) -> None:
        """Return when every client of the cohort has sent a valid HELLO."""
        self.listener.setblocking(False)  # a connection may be gone before accept is called
        try:
            self.selector.register(self.listener, selectors.EVENT_READ)
            while len(self.connections) < self.cohort.n:
                # Wake up at least once a second to close connections whose time is up.
                for key, _ in self.selector.select(timeout=1.0):
                    if key.fileobj is self.listener:
                        self._admit()
                    elif key.fileobj in self.silent:
                        self._greet(key.fileobj)
                    else:
                        self._hear_again(key.fileobj, key.data)
                self._close_expired()
        finally:
            self.selector.close()
            for sock in self.silent:
                sock.close()

    def _admit(self) -> None:
        """Take a new connection, unless too many are already waiting without a HELLO."""
        sock = _accept(self.listener)
        if sock is None:
            return
        if len(self.silent) >= MAX_SILENT:
            sock.close()
            self.say("connection refused: too many connections without a HELLO")
            return
        self.silent[sock] = time.monotonic() + self.timeout
        self.selector.register(sock, selectors.EVENT_READ)

    def _greet(self, sock) -> None:
        """Read the first frame of a connection and keep it only if it is a valid HELLO."""
        client_id = _read_hello(sock, self.timeout)
        del self.silent[sock]
        if client_id is None or client_id in self.connections:
            self._turn_away(sock, "connection refused: no valid HELLO, or the id is already taken")
            return
        if not self.cohort.has(client_id):
            # The server's own output. The client gets only the closed connection (DS-28).
            n = self.cohort.n
            self._turn_away(
                sock, f"connection refused: client {client_id} is not one of the {n} clients")
            return
        self.connections[client_id] = sock
        self.selector.modify(sock, selectors.EVENT_READ, client_id)
        self.say(f"client {client_id} connected")

    def _hear_again(self, sock, client_id: int) -> None:
        """Something came from a client that has said HELLO already.

        Usually it has closed the connection, and _receive drops it. A complete frame is
        ignored, because no round is running yet.
        """
        if _receive(self.connections, client_id, self.timeout, self.say) is None:
            self.selector.unregister(sock)

    def _close_expired(self) -> None:
        """Close the connections that have not said HELLO in time."""
        now = time.monotonic()
        for sock in [sock for sock, limit in self.silent.items() if now > limit]:
            del self.silent[sock]
            self._turn_away(sock, "connection closed: no HELLO in time")

    def _turn_away(self, sock, reason: str) -> None:
        self.selector.unregister(sock)
        sock.close()
        self.say(reason)


def _accept(listener) -> socket.socket | None:
    """Accept one connection, or return None if that fails.

    The other side may have left already, for example. One failed connection is no reason to
    stop waiting for the others.
    """
    try:
        sock, _ = listener.accept()
    except OSError:
        # With no file descriptor left the connection stays in the queue, and the selector
        # would report it again without end.
        time.sleep(ACCEPT_PAUSE_SECONDS)
        return None
    try:
        _send_at_once(sock)
    except OSError:
        sock.close()
        return None
    return sock


def _read_hello(sock, timeout) -> int | None:
    """Read the first frame of a connection. Return the client id, or None if it is not valid."""
    try:
        msg_type, body = recv_frame(sock, timeout)
    except ProtocolError:
        return None
    if msg_type != MsgType.HELLO or len(body) != 1 or not 1 <= body[0] <= MAX_CLIENTS:
        return None
    return body[0]


def _run_round(server, connections, round_no, timeout, say) -> None:
    """Pass frames to the server state machine until the round is completed or aborted.

    A lost connection is reported at once, and the state machine decides whether the round
    goes on. There is one deadline for a step and all clients together. If every message
    restarted it, a slow round could outlast the patience of the clients that have already
    answered, and a client could hold up the round with frames that the server ignores.
    """
    say(f"round {round_no}: start")
    _send_all(connections, server.start_round(round_no), timeout, say)
    step = None
    while server.state is not ServerState.IDLE:
        # A lost client cannot come back during a run, so waiting for it has no use.
        lost = [i for i in sorted(server.active) if i not in connections]
        if lost:
            _send_all(connections, server.client_gone(lost[0]), timeout, say)
            continue
        if server.state is not step:
            step = server.state
            deadline = time.monotonic() + timeout
            read_late = set()
        remaining = deadline - time.monotonic()
        waiting = connections
        if remaining <= 0:
            # A frame that is already here still counts, but only one from each client.
            waiting = {i: sock for i, sock in connections.items() if i not in read_late}
        client_id = _wait_readable(waiting, max(0, remaining))
        if client_id is None:
            _send_all(connections, server.on_timeout(), timeout, say)
            continue
        if remaining <= 0:
            read_late.add(client_id)
        # At least a moment, so that a complete frame that is already here can be read.
        limit = max(MIN_READ_SECONDS, deadline - time.monotonic())
        frame = _receive(connections, client_id, limit, say)
        if frame is not None:
            _send_all(connections, server.handle(client_id, *frame), timeout, say)


def _send_all(connections, per_client, timeout, say) -> None:
    """Send what the state machine returned. A client that cannot be reached is dropped."""
    for client_id, messages in per_client.items():
        for msg_type, body in messages:
            if client_id not in connections:
                break
            try:
                send_frame(connections[client_id], msg_type, body, timeout)
            except ProtocolError as error:
                _drop(connections, client_id, error, say)
            else:
                say(f"sent {msg_type.name} to client {client_id} ({len(body)} bytes)")


def _receive(connections, client_id, timeout, say) -> tuple[MsgType, bytes] | None:
    """Read one frame from a client. On a broken frame drop the client and return None."""
    try:
        msg_type, body = recv_frame(connections[client_id], timeout)
    except ProtocolError as error:
        _drop(connections, client_id, error, say)
        return None
    say(f"received {msg_type.name} from client {client_id} ({len(body)} bytes)")
    return msg_type, body


def _drop(connections, client_id, error, say) -> None:
    """Close a connection that failed. After a broken frame it cannot be used any more."""
    connections.pop(client_id).close()
    say(f"lost client {client_id} ({error})")


def _discard_late_frames(connections, timeout, say) -> None:
    """Throw away frames still in flight from an aborted round.

    The clients abort at about the same time and each one says so. The state machine would
    ignore these frames in the next round too. Reading them here keeps them out of it.
    """
    deadline = time.monotonic() + DISCARD_SECONDS
    while (remaining := deadline - time.monotonic()) > 0:
        client_id = _wait_readable(connections, remaining)
        if client_id is not None:
            _receive(connections, client_id, timeout, say)


# --- client side


def run_client(
    client,
    sock: socket.socket,
    *,
    timeout: float = TIMEOUT_SECONDS,
    recovery_timeout: float = RECOVERY_WAIT_SECONDS,
    stop_before: MsgType | None = None,
    on_event=None,
) -> bool:
    """Say HELLO, then pass frames to the client state machine until the connection ends.

    Returns True if the connection ended while the client was idle, which is the normal end.
    Returns False if it broke, or a frame was broken, during a round.

    While the client is idle, the wait for the first byte of a frame has no limit. The rest
    of a started frame must arrive within the constant TIMEOUT_SECONDS, whatever `timeout`
    is (section 2). During a round `timeout` limits the wait and the whole frame together.

    With recovery on, `recovery_timeout` takes its place for the messages after the upload
    (section 12b). stop_before is for the demonstration: just before the client would send its
    first message of this type it closes the connection, as if its process had crashed. This
    also gives False.

    The socket is closed on every path, so the server notices at once that we left.
    """
    say = on_event or _no_event
    try:
        send_frame(sock, MsgType.HELLO, pack_id(client.client_id), timeout)
        say("sent HELLO")
        while True:
            limit = recovery_timeout if client.waits_longer else timeout
            _client_step(client, sock, limit, timeout, stop_before, say)
    except _Crash:
        client.on_timeout()  # nothing is sent; this only erases the round secrets
        say(f"stopped before sending {stop_before.name}, like a crashed process")
        return False
    except ProtocolError as error:
        # From send_frame or recv_frame: closed, or no longer usable after a broken frame.
        say(f"connection ended ({error})")
        if client.state is ClientState.IDLE:
            return True
        client.on_timeout()  # its ABORT cannot be sent any more
        say(f"aborted the round ({error})")
        return False
    finally:
        sock.close()


class _Crash(Exception):
    """The simulated end of a client process."""


def _client_step(client, sock, timeout, send_timeout, stop_before, say) -> None:
    """Wait for one frame, or for the timeout, and send the replies of the state machine."""
    was_running = client.state is not ClientState.IDLE
    # An idle client does not know when the next round begins, so it has no time limit.
    # During a round, first wait for the start of a frame: if nothing came at all, the
    # connection is still in order and the ABORT can be sent on it. The limit covers the
    # wait and the whole frame together (section 2).
    deadline = time.monotonic() + timeout
    if not was_running:
        frame = recv_frame(sock, None)
    elif _wait_readable({client.client_id: sock}, timeout) is not None:
        frame = recv_frame(sock, deadline - time.monotonic())
    else:
        frame = None

    if frame is None:
        replies = client.on_timeout()
        aborted = True
    else:
        msg_type, body = frame
        say(f"received {msg_type.name} ({len(body)} bytes)")
        replies = client.handle(msg_type, body)
        refused = any(reply_type == MsgType.ABORT for reply_type, _ in replies)
        aborted = refused or (msg_type == MsgType.ABORT and was_running)

    if aborted:
        say(f"aborted the round ({client.abort_reason})")
    elif was_running and client.state is ClientState.IDLE:
        say("round completed, the sum is decoded")
    for reply_type, body in replies:
        if reply_type == stop_before:
            raise _Crash
        send_frame(sock, reply_type, body, send_timeout)
        say(f"sent {reply_type.name} ({len(body)} bytes)")
