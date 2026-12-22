"""A whole round in one process (design specification, DS-11).

This stands in for the network: it only moves bytes between the state machines and
makes no protocol decision.
"""

from collections import deque
from dataclasses import dataclass, field

import numpy as np

from secagg.client import ClientState
from secagg.params import CLIENT_IDS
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
    """
    dropouts = dropouts or {}
    if not set(dropouts) <= set(CLIENT_IDS):
        raise ValueError("only the clients 1..5 can drop out")
    if set(clients) != set(CLIENT_IDS):
        raise ValueError("clients must hold exactly the ids 1..5")

    ids = {client_name(client_id): client_id for client_id in CLIENT_IDS}
    queue = deque()  # (sender, receiver, type, body), first in first out
    transcript = []
    got_result = set()
    aborted_clients = set()
    dropped = set()

    def queue_from_server(per_client):
        for client_id, messages in per_client.items():
            for msg_type, body in messages:
                queue.append((SERVER, client_name(client_id), msg_type, body))

    def queue_from_client(client_id, messages):
        for msg_type, body in messages:
            if msg_type == dropouts.get(client_id):
                dropped.add(client_id)
                if connections_close:
                    # In line with the messages, so what it sent before is delivered first.
                    queue.append((client_name(client_id), SERVER, None, b""))
                return
            # A client sends ABORT exactly when it aborts by itself. This includes
            # refusing a ROUND_START, which leaves its state at IDLE.
            if msg_type == MsgType.ABORT:
                aborted_clients.add(client_id)
            queue.append((client_name(client_id), SERVER, msg_type, body))

    def deliver_to_client(client_id, msg_type, body):
        client = clients[client_id]
        state_before = client.state
        replies = client.handle(msg_type, body)
        # An ABORT from the server ends a running round without a reply.
        if msg_type == MsgType.ABORT and state_before is not ClientState.IDLE:
            aborted_clients.add(client_id)
        if msg_type == MsgType.RESULT:
            got_result.add(client_id)
        queue_from_client(client_id, replies)

    def deliver_all():
        while queue:
            sender, receiver, msg_type, body = queue.popleft()
            if msg_type is None:
                queue_from_server(server.client_gone(ids[sender]))
                continue
            if sender == SERVER and ids[receiver] in dropped:
                continue
            if sender == SERVER and tamper is not None:
                body = tamper(ids[receiver], msg_type, body)
                if body is None:
                    continue  # dropped, so it was never delivered
            transcript.append((sender, receiver, msg_type, len(body)))
            if receiver == SERVER:
                queue_from_server(server.handle(ids[sender], msg_type, body))
            else:
                deliver_to_client(ids[receiver], msg_type, body)

    queue_from_server(server.start_round(round_no))
    deliver_all()

    # With recovery the server's time limit can finish a step, and it comes before those of
    # the clients (section 12b). Each call ends one step, so this loop ends as well.
    while server.recovery and server.state is not ServerState.IDLE:
        queue_from_server(server.on_timeout())
        deliver_all()

    # Somebody still waits for a message that will not come. With real sockets the
    # timers of section 2 would end the round now.
    still_waiting = server.state is not ServerState.IDLE or any(
        client.state is not ClientState.IDLE
        for client_id, client in clients.items()
        if client_id not in dropped
    )
    if still_waiting:
        queue_from_server(server.on_timeout())
        for client_id, client in clients.items():
            if client_id not in dropped:
                queue_from_client(client_id, client.on_timeout())
        deliver_all()
    for client_id in dropped:
        clients[client_id].on_timeout()  # its process is gone, and its round secrets with it

    # A client that rejected its RESULT has aborted, so it does not count as served. With
    # recovery a client that the round went on without does not matter here.
    all_served = got_result == server.active and not aborted_clients & server.active
    return RoundOutcome(
        completed=server.raw_sum is not None and all_served,
        raw_sum=server.raw_sum,
        uploads=dict(server.received_updates),
        aborted_clients=aborted_clients,
        server_aborted=server.aborted,
        transcript=transcript,
        survivors=server.survivors,
        dropped_clients=dropped,
    )
