"""A view of the messages of one round, as a text table or as a picture.

This is a tool for looking, not part of the protocol. It shows only the names, directions
and sizes of messages, and never what is in them. Like the web site it shows five clients
(VIEW_COHORT); play_scenario_with runs a scenario for another number, for the tests.
"""

from dataclasses import dataclass
from itertools import groupby
from xml.sax.saxutils import escape

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

from secagg.attack import build_server
from secagg.client import Client
from secagg.cohort import Cohort
from secagg.data import default_sample
from secagg.evidence import verify_evidence
from secagg.identity import Roster, generate_signing_keys
from secagg.local import SERVER, RoundOutcome, client_name, run_round
from secagg.model import init_weights
from secagg.params import DEFAULT_CLIENTS, SERVER_ID
from secagg.roundmsg import roundmsg_bytes
from secagg.scenarios import LEARNING_RATE, ROUND, SCENARIOS, Scenario
from secagg.server import Server
from secagg.wire import MsgType

CLIENTS = "clients"  # the name for all clients together
VIEW_COHORT = Cohort(DEFAULT_CLIENTS)  # the views and the web site always show five clients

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
NORMAL_COLOUR = "#17261e"
DIFFERENT_COLOUR = "#a3246a"
LIFELINE_COLOUR = "#a9bdb1"


@dataclass(frozen=True)
class Step:
    """One message, or one message of one type between the server and each client."""

    sender: str
    receiver: str
    message: str             # the name of the message type
    size: int                # body length in bytes of one message
    count: int               # how many messages this step stands for, 1 or 5
    # Server to all: were the bodies identical? None if unknown.
    same_bytes: bool | None


@dataclass(frozen=True)
class Playback:
    """One scenario, run in this process. The single values describe its last round."""

    outcome: RoundOutcome
    steps: list[Step]
    sums: list  # the raw sum of every round, None for an aborted one
    updates: list[dict]  # for every round: client id -> encoded update
    round_messages: dict[int, bytes]  # client id -> what it received, without a signature
    evidence: int | None  # valid evidence records; None if the scenario is not signed


def traced_round(scenario: str, *, target_id=1, seed=0) -> tuple[RoundOutcome, list[Step]]:
    """Run a demonstration scenario and return the outcome and the steps of its last round."""
    playback = play_scenario(scenario, target_id=target_id, seed=seed)
    return playback.outcome, playback.steps


def play_scenario(scenario: str, *, target_id=1, seed=0) -> Playback:
    """Run a demonstration scenario in this process, with keys made in memory, five clients."""
    return play_scenario_with(VIEW_COHORT, scenario, target_id=target_id, seed=seed)


def play_scenario_with(cohort: Cohort, scenario: str, *, target_id=1, seed=0) -> Playback:
    """Run a scenario in this process for another number of clients. Used by the tests.

    The steps are grouped by the number of the cohort, but the pictures draw five clients.
    """
    if scenario not in SCENARIOS:
        raise ValueError("unknown scenario")
    cohort.check_id(target_id)
    settings = SCENARIOS[scenario]
    settings.check_cohort(cohort)
    server, clients, roster, server_key = _make_parties(settings, cohort, target_id, seed)
    bodies = []
    round_messages = {}

    def record(client_id, msg_type, body):
        """Note the body, because the transcript has only its length. Do not change it."""
        bodies.append(_comparable(msg_type, body, cohort))
        if msg_type == MsgType.ROUND_MSG:
            round_messages[client_id] = bodies[-1]
        return body

    dropouts = dict.fromkeys(settings.lost_before_upload, MsgType.MASKED_UPDATE)
    dropouts |= dict.fromkeys(settings.lost_after_upload, MsgType.SURVIVOR_SIG)
    last_round = ROUND + settings.rounds - 1
    sums, updates = [], []
    for round_no in range(ROUND, last_round + 1):
        last = {"tamper": record, "dropouts": dropouts} if round_no == last_round else {}
        outcome = run_round(server, clients, round_no, **last)
        sums.append(outcome.raw_sum)
        updates.append({i: c.encoded_update for i, c in clients.items()
                        if c.encoded_update is not None})
    evidence = _count_evidence(clients, server_key, roster) if settings.signed else None
    steps = group_steps(outcome.transcript, bodies, cohort=cohort)
    return Playback(outcome, steps, sums, updates, round_messages, evidence)


def _count_evidence(clients, server_key, roster) -> int:
    """Count the clients whose record holds for somebody who has only the public keys."""
    records = [client.evidence for client in clients.values() if client.evidence is not None]
    return sum(verify_evidence(record, server_key, roster) for record in records)


def _make_parties(
    settings: Scenario, cohort: Cohort, target_id: int, seed: int
) -> tuple[Server, dict[int, Client], Roster, RSAPublicKey | None]:
    """Build the server and the clients of a scenario, with their public keys.

    Their keys are new and exist only in memory, so no key file and no password is needed.
    """
    ids = cohort.ids
    keys = generate_signing_keys((*ids, SERVER_ID) if settings.signed else ids)
    signing_key = keys.pop(SERVER_ID, None)
    roster = Roster({client_id: key.public_key() for client_id, key in keys.items()})
    server_key = signing_key.public_key() if settings.signed else None
    server = build_server(
        init_weights(seed),
        LEARNING_RATE,
        attack=settings.attack,
        target_id=target_id,
        recovery=settings.recovery,
        cohort=cohort,
        expect_fingerprints=settings.defence_b,
        expect_defence_a=settings.defence_a,
        signing_key=signing_key,
    )
    clients = {
        client_id: Client(
            client_id,
            keys[client_id],
            roster,
            default_sample(client_id),
            defence_a=settings.defence_a,
            defence_b=settings.defence_b,
            server_key=server_key,
            recovery=settings.recovery,
        )
        for client_id in ids
    }
    return server, clients, roster, server_key


def _comparable(msg_type: MsgType, body: bytes, cohort: Cohort) -> bytes | None:
    """Return the part of a message that should be the same for every client, or None."""
    if msg_type == MsgType.ROUND_MSG:
        # Without the server's signature, if there is one. It differs for every client even
        # when the server is honest, because every RSA-PSS signature has a random salt.
        return body[: roundmsg_bytes(cohort)]
    if msg_type == MsgType.SHARE_LIST:
        return None  # differs by design: each client gets its own shares
    return body


def group_steps(transcript, bodies=None, *, cohort: Cohort = VIEW_COHORT) -> list[Step]:
    """Turn a transcript into steps: one message of one type to or from each client is a step.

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
            members = _same_kind(waiting, from_server, cohort)
            steps.append(_make_step([waiting[i] for i in members], from_server, cohort))
            waiting = [item for i, item in enumerate(waiting) if i not in members]
    return steps


def _same_kind(waiting, from_server: bool, cohort: Cohort) -> list[int]:
    """Return the positions of the messages that form one step with the first message.

    These are one for each client, or else only the first message itself.
    """
    _, _, first_type, first_size = waiting[0][0]
    position_of = {}  # client name -> position of its first matching message
    for i, ((sender, receiver, msg_type, size), _) in enumerate(waiting):
        # A step shows one size, so messages of different sizes stay apart.
        if (msg_type, size) == (first_type, first_size):
            position_of.setdefault(receiver if from_server else sender, i)
    return list(position_of.values()) if len(position_of) == cohort.n else [0]


def _make_step(members, from_server: bool, cohort: Cohort) -> Step:
    """Build the step for one message or for a group of one message per client."""
    (sender, receiver, msg_type, size), _ = members[0]
    same_bytes = None
    if len(members) == cohort.n:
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
    for client_id in VIEW_COHORT.ids:
        x_of[client_name(client_id)] = SERVER_X + client_id * LIFELINE_GAP
    height = FIRST_ROW_Y + ROW_HEIGHT * len(steps)

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{height}" '
        f'viewBox="0 0 {WIDTH} {height}" '
        'font-family="Familjen Grotesk, Helvetica, Arial, sans-serif">',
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
    all_clients = [client_name(client_id) for client_id in VIEW_COHORT.ids]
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
