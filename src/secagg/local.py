"""A whole round in one process (design specification, DS-11).

This stands in for the network: it only moves bytes between the state machines and
makes no protocol decision.
"""

from collections import deque
from dataclasses import dataclass, field

import numpy as np

from secagg.client import ClientState
from secagg.server import ServerState
from secagg.wire import MsgType

SERVER = "server"


@dataclass
class RoundOutcome:
    """What happened in one round."""

    completed: bool                    # the server has a sum and all clients still active got it
    raw_sum: np.ndarray | None         # the server's uint32 sum
    uploads: dict[int, np.ndarray]     # masked updates the server received, by client id
    aborted_clients: set[int]          # clients that aborted this round
    server_aborted: bool
    transcript: list[tuple[str, str, MsgType, int]]  # (sender, receiver, type, body length)
    survivors: tuple[int, ...] | None = None  # whose updates are in the sum
    dropped_clients: set[int] = field(default_factory=set)  # went silent, see run_round


def client_name(client_id: int) -> str:
    """Return the name used in the transcript."""
    return f"client{client_id}"


def run_round(
    server, clients, round_no, *, tamper=None, dropouts=None, connections_close=True
) -> RoundOutcome:
    """Run one round and return its outcome.

    tamper(client_id, msg_type, body) is called for every server-to-client message. It
    returns the body to deliver, or None to drop the message.

    dropouts maps a client id to a message type. The client goes silent just before it would
    send its first message of that type: neither this message nor a later one is sent, and
    nothing reaches it any more. With connections_close the server learns of it at once, as
    from a closed connection. Without, only its time limit can end the waiting.

    clients holds the ids of the server's cohort, or some of them: an id that is missing stands
    for a client that is gone from the start, and messages to it are dropped. The rosters of
    the clients may name another number than the server; that is how a disagreement is played.
    """
    dropouts = dropouts or {}
    ids = set(server.cohort.ids)
    if not set(dropouts) <= ids:
        raise ValueError(f"only the clients 1 to {server.cohort.n} can drop out")
    if not set(clients) <= ids:
        raise ValueError(f"clients must hold ids of the server's {server.cohort.n} clients")
    return _LocalRound(server, clients, tamper, dropouts, connections_close).run(round_no)


class _LocalRound:
    """The messages in flight and what has been noted down during one round."""

    def __init__(self, server, clients, tamper, dropouts, connections_close):
        self.server = server
        self.clients = clients
        self.tamper = tamper
        self.dropouts = dropouts
        self.connections_close = connections_close
        self.queue = deque()  # (client id, sent by the server, type, body), first in first out
        self.transcript = []
        self.got_result = set()
        self.aborted_clients = set()
        self.dropped = set()

    def run(self, round_no: int) -> RoundOutcome:
        """Deliver messages until the round is over for everybody."""
        self._queue_from_server(self.server.start_round(round_no))
        self._deliver_all()

        # With recovery the server's time limit can finish a step, and it comes before those
        # of the clients (section 12b). Each call ends one step, so this loop ends as well.
        while self.server.recovery and self.server.state is not ServerState.IDLE:
            self._queue_from_server(self.server.on_timeout())
            self._deliver_all()

        if self._somebody_waits():
            # The message will not come. With real sockets the timers of section 2 would end
            # the round now.
            self._queue_from_server(self.server.on_timeout())
            for client_id, client in self.clients.items():
                if client_id not in self.dropped:
                    self._queue_from_client(client_id, client.on_timeout())
            self._deliver_all()
        for client_id in self.dropped:
            # Its process is gone, and its round secrets with it.
            self.clients[client_id].on_timeout()
        return self._outcome()

    def _queue_from_server(self, per_client) -> None:
        for client_id, messages in per_client.items():
            for msg_type, body in messages:
                self.queue.append((client_id, True, msg_type, body))

    def _queue_from_client(self, client_id, messages) -> None:
        for msg_type, body in messages:
            if msg_type == self.dropouts.get(client_id):
                self.dropped.add(client_id)
                if self.connections_close:
                    # In line with the messages, so what it sent before is delivered first.
                    self.queue.append((client_id, False, None, b""))
                return
            # A client sends ABORT exactly when it aborts by itself. This includes
            # refusing a ROUND_START, which leaves its state at IDLE.
            if msg_type == MsgType.ABORT:
                self.aborted_clients.add(client_id)
            self.queue.append((client_id, False, msg_type, body))

    def _deliver_all(self) -> None:
        while self.queue:
            client_id, from_server, msg_type, body = self.queue.popleft()
            if from_server:
                self._deliver_to_client(client_id, msg_type, body)
            elif msg_type is None:
                self._queue_from_server(self.server.client_gone(client_id))
            else:
                self.transcript.append((client_name(client_id), SERVER, msg_type, len(body)))
                self._queue_from_server(self.server.handle(client_id, msg_type, body))

    def _deliver_to_client(self, client_id, msg_type, body) -> None:
        if client_id in self.dropped or client_id not in self.clients:
            return
        if self.tamper is not None:
            body = self.tamper(client_id, msg_type, body)
            if body is None:
                return  # dropped, so it was never delivered
        self.transcript.append((SERVER, client_name(client_id), msg_type, len(body)))
        client = self.clients[client_id]
        was_running = client.state is not ClientState.IDLE
        replies = client.handle(msg_type, body)
        # An ABORT from the server ends a running round without a reply.
        if msg_type == MsgType.ABORT and was_running:
            self.aborted_clients.add(client_id)
        if msg_type == MsgType.RESULT:
            self.got_result.add(client_id)
        self._queue_from_client(client_id, replies)

    def _somebody_waits(self) -> bool:
        return self.server.state is not ServerState.IDLE or any(
            client.state is not ClientState.IDLE
            for client_id, client in self.clients.items()
            if client_id not in self.dropped
        )

    def _outcome(self) -> RoundOutcome:
        server = self.server
        # A client that rejected its RESULT has aborted, so it does not count as served. With
        # recovery a client that the round went on without does not matter here.
        all_served = self.got_result == server.active and not self.aborted_clients & server.active
        return RoundOutcome(
            completed=server.raw_sum is not None and all_served,
            raw_sum=server.raw_sum,
            uploads=dict(server.received_updates),
            aborted_clients=self.aborted_clients,
            server_aborted=server.aborted,
            transcript=self.transcript,
            survivors=server.survivors,
            dropped_clients=self.dropped,
        )
