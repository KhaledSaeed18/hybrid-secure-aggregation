"""A view of the messages of one round, as a text table or as a picture.

This is a tool for looking, not part of the protocol. It shows only the names, directions
and sizes of messages, and never what is in them.
"""

from dataclasses import dataclass
from itertools import groupby
from xml.sax.saxutils import escape

from secagg.attack import DifferencingServer, MaliciousServer
from secagg.client import Client
from secagg.data import default_sample
from secagg.demo import DIFFERENCE, LEARNING_RATE, ROUND, SCENARIOS
from secagg.identity import Roster, generate_signing_key
from secagg.local import SERVER, RoundOutcome, client_name, run_round
from secagg.model import init_weights
from secagg.params import CLIENT_IDS, N_CLIENTS, ROUNDMSG_BYTES
from secagg.server import Server
from secagg.wire import MsgType

CLIENTS = "clients"  # the name for all five clients together

# The picture. All sizes are in pixels.
WIDTH = 800
LABEL_X = 20        # the text column on the left
SERVER_X = 330      # the first lifeline
LIFELINE_GAP = 84   # from one lifeline to the next
TITLE_Y = 30
NAMES_Y = 64
LIFELINE_TOP = 74
FIRST_ROW_Y = 100
ROW_HEIGHT = 44
MARK = 4            # half the side of a start square, and half the width of an arrowhead
HEAD_LENGTH = 10
NORMAL_COLOUR = "#334155"
DIFFERENT_COLOUR = "#c2410c"
LIFELINE_COLOUR = "#cbd5e1"


@dataclass(frozen=True)
class Step:
    """One message, or five messages of one type between the server and all clients."""

    sender: str
    receiver: str
    message: str             # the name of the message type
    size: int                # body length in bytes of one message
    count: int               # how many messages this step stands for, 1 or 5
    # Server to all: were the five bodies identical? None if unknown.
    same_bytes: bool | None


def traced_round(scenario: str, *, target_id=1, seed=0) -> tuple[RoundOutcome, list[Step]]:
    """Run one round of a demonstration scenario in this process and return its steps.

    Of a scenario with several rounds, the last one is shown.
    """
    if scenario not in SCENARIOS:
        raise ValueError("unknown scenario")
    if target_id not in CLIENT_IDS:
        raise ValueError("target id must be 1 to 5")
    settings = SCENARIOS[scenario]

    # New keys that exist only in memory, so no key file and no password is needed.
    keys = {client_id: generate_signing_key() for client_id in CLIENT_IDS}
    roster = Roster({client_id: key.public_key() for client_id, key in keys.items()})
    server_key = generate_signing_key() if settings.signed else None

    weights = init_weights(seed)
    options = {"expect_fingerprints": settings.defence_b, "signing_key": server_key,
               "expect_defence_a": settings.defence_a}
    if settings.attack == DIFFERENCE:
        server = DifferencingServer(weights, LEARNING_RATE, target_id, **options)
    elif settings.attack is None:
        server = Server(weights, LEARNING_RATE, recovery=settings.recovery, **options)
    else:
        server = MaliciousServer(
            weights, LEARNING_RATE, target_id, variant=settings.attack,
            recovery=settings.recovery, **options
        )
    clients = {
        client_id: Client(
            client_id,
            keys[client_id],
            roster,
            default_sample(client_id),
            defence_a=settings.defence_a,
            defence_b=settings.defence_b,
            server_key=server_key.public_key() if settings.signed else None,
            recovery=settings.recovery,
        )
        for client_id in CLIENT_IDS
    }

    bodies = []

    def record(client_id, msg_type, body):
        # The transcript has only lengths, but same_bytes needs the bodies themselves.
        # Of a ROUND_MSG only the round message itself is compared. A signature of the server
        # after it differs for every client even when the server is honest, because every
        # RSA-PSS signature has a random salt.
        if msg_type == MsgType.ROUND_MSG:
            bodies.append(body[:ROUNDMSG_BYTES])
        elif msg_type == MsgType.SHARE_LIST:
            # These differ by design, because each client gets its own shares. Comparing them
            # would raise a false alarm in the table.
            bodies.append(None)
        else:
            bodies.append(body)
        return body  # unchanged, so looking does not disturb the round

    dropouts = dict.fromkeys(settings.lost_before_upload, MsgType.MASKED_UPDATE)
    dropouts |= dict.fromkeys(settings.lost_after_upload, MsgType.SURVIVOR_SIG)
    last_round = ROUND + settings.rounds - 1
    for round_no in range(ROUND, last_round):
        run_round(server, clients, round_no)
    outcome = run_round(server, clients, last_round, tamper=record, dropouts=dropouts)
    return outcome, group_steps(outcome.transcript, bodies)


def group_steps(transcript, bodies=None) -> list[Step]:
    """Turn a transcript into steps, with five messages of one type as one step.

    bodies, if given, holds the body of every server-to-client message, in the same order.
    """
    if bodies is not None:
        if len(bodies) != sum(sender == SERVER for sender, *_ in transcript):
            raise ValueError("there must be one body for each message from the server")
        bodies = iter(bodies)

    steps = []
    # A run is a stretch of messages in one direction. Grouping looks at a whole run because
    # the server sends KEY_LIST and ROUND_MSG to client 1, then both to client 2, and so on.
    for from_server, run in groupby(transcript, key=lambda entry: entry[0] == SERVER):
        waiting = []  # (message of the transcript, its body or None)
        for entry in run:
            waiting.append((entry, next(bodies) if from_server and bodies is not None else None))
        while waiting:
            members = _same_kind(waiting, from_server)
            steps.append(_make_step([waiting[i] for i in members], from_server))
            waiting = [item for i, item in enumerate(waiting) if i not in members]
    return steps


def _same_kind(waiting, from_server: bool) -> list[int]:
    """Return the positions of the messages that form one step with the first message.

    These are five, one for each client, or else only the first message itself.
    """
    _, _, first_type, first_size = waiting[0][0]
    position_of = {}  # client name -> position of its first matching message
    for i, ((sender, receiver, msg_type, size), _) in enumerate(waiting):
        # A step shows one size, so messages of different sizes stay apart.
        if (msg_type, size) == (first_type, first_size):
            position_of.setdefault(receiver if from_server else sender, i)
    return list(position_of.values()) if len(position_of) == N_CLIENTS else [0]


def _make_step(members, from_server: bool) -> Step:
    """Build the step for one message or for a group of five."""
    (sender, receiver, msg_type, size), _ = members[0]
    same_bytes = None
    if len(members) == N_CLIENTS:
        if from_server:
            receiver = CLIENTS
            bodies = [body for _, body in members]
            if None not in bodies:
                same_bytes = len(set(bodies)) == 1
        else:
            sender = CLIENTS
    return Step(sender, receiver, MsgType(msg_type).name, size, len(members), same_bytes)


def format_steps(steps) -> str:
    """Return a plain text table with one line for each step."""
    notes = {None: "", True: "same for all", False: "DIFFERENT per client"}
    lines = []
    for number, step in enumerate(steps, start=1):
        line = (
            f"{number:>2}  {step.sender:<7} -> {step.receiver:<7}  "
            f"{step.message:<16}  {step.size:>6} bytes  {notes[step.same_bytes]}"
        )
        lines.append(line.rstrip())
    return "\n".join(lines)


def steps_to_svg(steps, title: str) -> str:
    """Return the steps as a complete SVG picture, from top to bottom."""
    x_of = {SERVER: SERVER_X}
    for client_id in CLIENT_IDS:
        x_of[client_name(client_id)] = SERVER_X + client_id * LIFELINE_GAP
    height = FIRST_ROW_Y + ROW_HEIGHT * len(steps)

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{height}" '
        f'viewBox="0 0 {WIDTH} {height}" font-family="Helvetica, Arial, sans-serif">',
        # Without its own background the dark text would vanish on a dark page.
        f'<rect x="0" y="0" width="{WIDTH}" height="{height}" fill="#ffffff"/>',
        _text(LABEL_X, TITLE_Y, title, size=18, bold=True),
    ]
    for name, x in x_of.items():
        shown = name.replace("client", "client ")
        parts.append(_text(x, NAMES_Y, shown, size=13, bold=True, anchor="middle"))
        parts.append(
            f'<line x1="{x}" y1="{LIFELINE_TOP}" x2="{x}" y2="{height - 14}" '
            f'stroke="{LIFELINE_COLOUR}" stroke-width="2"/>'
        )
    for row, step in enumerate(steps):
        parts += _draw_step(row, step, x_of)
    parts.append("</svg>")
    return "\n".join(parts) + "\n"


def _draw_step(row: int, step: Step, x_of: dict[str, int]) -> list[str]:
    """Draw one row: the label on the left and the arrows between the lifelines."""
    y = FIRST_ROW_Y + row * ROW_HEIGHT
    colour = NORMAL_COLOUR
    details = f"{step.size} bytes"
    if step.count > 1:
        details += " each"
    if step.same_bytes is False:
        colour = DIFFERENT_COLOUR
        details += ", different per client"
    parts = [
        _text(LABEL_X, y - 2, f"{row + 1}. {step.message}", size=14, bold=True, colour=colour),
        _text(LABEL_X, y + 14, details, size=12, colour=colour),
    ]
    all_clients = [client_name(client_id) for client_id in CLIENT_IDS]
    senders = all_clients if step.sender == CLIENTS else [step.sender]
    receivers = all_clients if step.receiver == CLIENTS else [step.receiver]
    for sender in senders:
        for receiver in receivers:
            parts += _arrow(x_of[sender], x_of[receiver], y, colour)
    return parts


def _arrow(start: int, end: int, y: int, colour: str) -> list[str]:
    """Draw a horizontal arrow.

    The arrows of a group lie on top of each other. The square at each start and the head
    at each end show which lifelines take part.
    """
    back = end - HEAD_LENGTH if end > start else end + HEAD_LENGTH
    return [
        f'<line x1="{start}" y1="{y}" x2="{back}" y2="{y}" stroke="{colour}" stroke-width="2"/>',
        f'<rect x="{start - MARK}" y="{y - MARK}" width="{2 * MARK}" height="{2 * MARK}" '
        f'fill="{colour}"/>',
        f'<polygon points="{end},{y} {back},{y - MARK - 1} {back},{y + MARK + 1}" '
        f'fill="{colour}"/>',
    ]


def _text(x, y, text, *, size, bold=False, colour=NORMAL_COLOUR, anchor="start") -> str:
    """Return one text element. Characters with a meaning in XML are escaped."""
    weight = "bold" if bold else "normal"
    return (
        f'<text x="{x}" y="{y}" font-size="{size}" font-weight="{weight}" '
        f'text-anchor="{anchor}" fill="{colour}">{escape(text)}</text>'
    )
