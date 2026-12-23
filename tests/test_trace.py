"""The view of the messages of one round (interfaces, "a View of One Round").

traced_round makes its own keys in memory, so one result per scenario is shared by the
tests that only read it.
"""
import dataclasses
import os
import re
import subprocess
import sys
import threading
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path

import pytest

from secagg import identity, trace
from secagg.identity import generate_signing_key
from secagg.params import D
from secagg.trace import Step, format_steps, group_steps, steps_to_svg, traced_round
from secagg.wire import MsgType

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "show_round.py"
FIGURES = ROOT / "docs" / "figures"
IDS = (1, 2, 3, 4, 5)
CLIENTS = [f"client{i}" for i in IDS]
SVG = "{http://www.w3.org/2000/svg}"

HONEST_NAMES = ["ROUND_START", "KEY_ADVERT", "KEY_LIST", "ROUND_MSG", "FINGERPRINT",
                "FINGERPRINT_LIST", "MASKED_UPDATE", "RESULT"]
HONEST_SIZES = [8, 777, 3885, 203_656, 457, 2285, 9 + 4 * D, 8 + 4 * D]


@pytest.fixture(scope="module")
def honest():
    return traced_round("honest")


@pytest.fixture(scope="module")
def attack():
    return traced_round("attack")


@pytest.fixture(scope="module")
def defence_b():
    return traced_round("attack-defence-b")


@pytest.fixture(scope="module")
def evidence():
    return traced_round("attack-evidence")


def names(steps):
    return [step.message for step in steps]


def only_step(steps, message):
    found = [step for step in steps if step.message == message]
    assert len(found) == 1, steps
    return found[0]


def from_server(msg_type, length, ids=IDS):
    return [("server", f"client{i}", msg_type, length) for i in ids]


def from_clients(msg_type, length, ids=IDS):
    return [(f"client{i}", "server", msg_type, length) for i in ids]


def texts_of(svg):
    """All the text of the picture, one string per text element."""
    return ["".join(element.itertext()) for element in ET.fromstring(svg).iter(f"{SVG}text")]


# --- group_steps


def test_five_messages_from_the_server_become_one_step():
    """trace.py, group_steps: receiver "clients", count 5."""
    assert group_steps(from_server(MsgType.ROUND_START, 8)) == [
        Step("server", "clients", "ROUND_START", 8, 5, None)
    ]


def test_five_messages_from_the_clients_become_one_step():
    """trace.py, group_steps: sender "clients", count 5."""
    assert group_steps(from_clients(MsgType.KEY_ADVERT, 777)) == [
        Step("clients", "server", "KEY_ADVERT", 777, 5, None)
    ]


@pytest.mark.parametrize("entry", [
    ("server", "client3", MsgType.ABORT, 9),
    ("client2", "server", MsgType.ABORT, 9),
])
def test_a_single_message_keeps_its_real_names(entry):
    """trace.py, group_steps: everything else is a step with count 1."""
    sender, receiver, _, length = entry
    assert group_steps([entry]) == [Step(sender, receiver, "ABORT", length, 1, None)]


def test_four_messages_from_the_server_are_not_a_group_of_five():
    """trace.py, group_steps: a group stands for the five clients."""
    steps = group_steps(from_server(MsgType.ABORT, 9, IDS[:4]))
    assert [step.count for step in steps] == [1, 1, 1, 1]
    assert [step.receiver for step in steps] == CLIENTS[:4]


def test_groups_keep_the_order_of_the_transcript():
    """trace.py, group_steps: consecutive messages of one type make one step."""
    transcript = (from_server(MsgType.ROUND_START, 8) + from_clients(MsgType.KEY_ADVERT, 777)
                  + from_server(MsgType.RESULT, 100))
    assert names(group_steps(transcript)) == ["ROUND_START", "KEY_ADVERT", "RESULT"]


def test_identical_bodies_are_marked_as_the_same_bytes():
    """trace.py, group_steps: bodies aligned with the server-to-client messages."""
    (step,) = group_steps(from_server(MsgType.ROUND_MSG, 3), [b"abc"] * 5)
    assert step.same_bytes is True


def test_one_different_body_is_marked_as_not_the_same_bytes():
    """trace.py, group_steps: same_bytes compares all five bodies."""
    bodies = [b"abc", b"abc", b"abd", b"abc", b"abc"]
    (step,) = group_steps(from_server(MsgType.ROUND_MSG, 3), bodies)
    assert step.same_bytes is False


def test_bodies_are_aligned_with_the_messages_of_the_server_only():
    """trace.py, group_steps: client messages have no entry in bodies."""
    transcript = (from_server(MsgType.ROUND_START, 1) + from_clients(MsgType.KEY_ADVERT, 2)
                  + from_server(MsgType.ROUND_MSG, 1))
    steps = group_steps(transcript, [b"a"] * 5 + [b"a", b"b", b"a", b"a", b"a"])
    assert [step.same_bytes for step in steps] == [True, None, False]


def test_an_empty_transcript_has_no_steps():
    """trace.py, group_steps."""
    assert group_steps([]) == []


def test_a_step_cannot_be_changed():
    """trace.py: Step is a frozen dataclass."""
    step = Step("server", "clients", "RESULT", 8, 5, True)
    with pytest.raises(dataclasses.FrozenInstanceError):
        step.size = 9


# --- traced_round


def test_an_honest_round_completes(honest):
    """trace.py, traced_round: returns the outcome of run_round."""
    assert honest[0].completed is True


def test_an_honest_round_has_the_eight_messages_of_the_protocol(honest):
    """trace.py, traced_round, with the sizes of local.py."""
    pairs = {(step.message, step.size) for step in honest[1]}
    assert pairs == set(zip(HONEST_NAMES, HONEST_SIZES))


def test_an_honest_round_is_eight_steps_in_protocol_order(honest):
    """trace.py: a message that goes to or from all five clients is one step."""
    assert names(honest[1]) == HONEST_NAMES


def test_every_step_of_an_honest_round_stands_for_five_messages(honest):
    """trace.py, group_steps: count 5."""
    assert Counter(step.count for step in honest[1]) == {5: 8}


def test_the_honest_round_message_is_the_same_for_all(honest):
    """trace.py, Step.same_bytes."""
    assert only_step(honest[1], "ROUND_MSG").same_bytes is True


def test_a_suppression_attack_without_defences_completes(attack):
    """trace.py, traced_round with demo.SCENARIOS."""
    assert attack[0].completed is True


def test_the_attacked_round_message_differs_per_client(attack):
    """trace.py, Step.same_bytes."""
    assert only_step(attack[1], "ROUND_MSG").same_bytes is False


def test_defence_b_stops_the_round_before_any_upload(defence_b):
    """trace.py, traced_round with demo.SCENARIOS."""
    outcome, steps = defence_b
    assert outcome.completed is False
    assert outcome.uploads == {}
    assert "MASKED_UPDATE" not in names(steps)
    assert "ABORT" in names(steps)


def test_the_round_message_stopped_by_defence_b_differs_per_client(defence_b):
    """trace.py, Step.same_bytes."""
    assert only_step(defence_b[1], "ROUND_MSG").same_bytes is False


def test_a_signed_attack_does_not_complete(evidence):
    """trace.py, traced_round: signed scenarios included."""
    assert evidence[0].completed is False


@pytest.mark.parametrize("message, size", [("ROUND_MSG", 204_040), ("FINGERPRINT", 841)])
def test_a_signed_round_has_the_longer_messages(evidence, message, size):
    """trace.py, traced_round: a server key is made for a signed scenario."""
    assert {step.size for step in evidence[1] if step.message == message} == {size}


def test_the_keys_are_made_side_by_side(monkeypatch):
    """One after the other they take far longer than the round itself."""
    together = threading.Barrier(6, timeout=10)  # five clients and the server

    def generate():
        together.wait()  # raises unless all six are being made at the same time
        return generate_signing_key()

    monkeypatch.setattr(identity, "generate_signing_key", generate)
    outcome, _ = trace.traced_round("honest-signed")
    assert outcome.completed is True


def test_an_unknown_scenario_is_refused():
    """trace.py, traced_round: ValueError."""
    with pytest.raises(ValueError):
        traced_round("no-such-scenario")


@pytest.mark.parametrize("target_id", [0, 6])
def test_a_target_outside_1_to_5_is_refused(target_id):
    """trace.py, traced_round: ValueError."""
    with pytest.raises(ValueError):
        traced_round("attack", target_id=target_id)


def test_another_target_gives_the_same_messages(defence_b):
    """trace.py, traced_round: target_id."""
    _, steps = traced_round("attack-defence-b", target_id=3)
    assert names(steps) == names(defence_b[1])


# --- format_steps


def step_lines(steps):
    """The line of each step, found by its running number."""
    lines = format_steps(steps).splitlines()
    found = []
    for number in range(1, len(steps) + 1):
        matching = [line for line in lines if re.match(rf"\W*{number}(?!\d)", line)]
        assert len(matching) == 1, lines
        found.append(matching[0])
    return found


def test_the_table_has_one_line_per_step_and_few_others(honest):
    """trace.py, format_steps."""
    lines = [line for line in format_steps(honest[1]).splitlines() if line.strip()]
    assert len(honest[1]) <= len(lines) <= len(honest[1]) + 4


def test_each_numbered_line_shows_its_step(honest):
    """trace.py, format_steps: number from 1, sender, receiver, message name, size."""
    for step, line in zip(honest[1], step_lines(honest[1])):
        plain = line.replace(",", "")
        for part in (step.sender, step.receiver, step.message, str(step.size)):
            assert part in plain, line


def test_the_table_says_that_the_honest_round_message_is_the_same(honest):
    """trace.py, format_steps: the note of a server-to-all step."""
    line = step_lines(honest[1])[names(honest[1]).index("ROUND_MSG")]
    assert "same for all" in line


def test_the_table_says_that_the_attacked_round_message_differs(attack):
    """trace.py, format_steps: the note of a server-to-all step."""
    line = step_lines(attack[1])[names(attack[1]).index("ROUND_MSG")]
    assert "DIFFERENT per client" in line


@pytest.mark.parametrize("fixture", ["honest", "defence_b"])
def test_the_table_has_no_colour_codes(request, fixture):
    """trace.py, format_steps."""
    assert "\x1b" not in format_steps(request.getfixturevalue(fixture)[1])


# --- steps_to_svg


@pytest.mark.parametrize("fixture", ["honest", "defence_b"])
def test_the_picture_is_an_svg_document(request, fixture):
    """trace.py, steps_to_svg: starts with <svg and declares the namespace."""
    svg = steps_to_svg(request.getfixturevalue(fixture)[1], "A round")
    assert svg.lstrip().startswith("<svg")
    assert 'xmlns="http://www.w3.org/2000/svg"' in svg
    assert ET.fromstring(svg).tag == f"{SVG}svg"


@pytest.mark.parametrize("fixture", ["honest", "defence_b"])
def test_the_picture_shows_the_title_and_every_message(request, fixture):
    """trace.py, steps_to_svg: title at the top, each row labelled."""
    steps = request.getfixturevalue(fixture)[1]
    text = "\n".join(texts_of(steps_to_svg(steps, "A round to look at")))
    assert "A round to look at" in text
    for name in set(names(steps)):
        assert name in text


def test_the_picture_uses_only_plain_elements(defence_b):
    """trace.py, steps_to_svg: line, text, rect, polygon and path."""
    root = ET.fromstring(steps_to_svg(defence_b[1], "A round"))
    plain = {f"{SVG}{tag}" for tag in ("svg", "line", "text", "rect", "polygon", "path")}
    assert {element.tag for element in root.iter()} <= plain


def test_the_picture_has_no_script_and_no_link(defence_b):
    """trace.py, steps_to_svg: it shows on a web page as it is."""
    svg = steps_to_svg(defence_b[1], "A round")
    assert "<script" not in svg
    assert "href" not in svg


def test_the_title_is_escaped(honest):
    """trace.py, steps_to_svg: text is escaped for XML."""
    svg = steps_to_svg(honest[1], "a <&> b")
    assert "<&>" not in svg
    assert any("a <&> b" in text for text in texts_of(svg))


def test_the_picture_marks_a_message_that_differs_per_client(attack):
    """trace.py, steps_to_svg: the label of a step with same_bytes False."""
    assert "different per client" in steps_to_svg(attack[1], "A round")


def test_the_picture_of_an_honest_round_has_no_such_mark(honest):
    """trace.py, steps_to_svg."""
    assert "different per client" not in steps_to_svg(honest[1], "A round")


def test_the_same_steps_give_the_same_picture(honest):
    """trace.py, steps_to_svg."""
    assert steps_to_svg(honest[1], "A round") == steps_to_svg(honest[1], "A round")


@pytest.mark.parametrize("render", [format_steps, lambda steps: steps_to_svg(steps, "A round")],
                         ids=["table", "picture"])
def test_no_long_hex_or_base64_run_is_shown(honest, render):
    """trace.py: a view of names and sizes, never of contents."""
    output = render(honest[1])
    assert re.search(r"[0-9a-fA-F]{16,}", output) is None
    assert re.search(r"[A-Za-z0-9+/]{24,}", output) is None


# --- the two pictures in docs/figures


@pytest.mark.parametrize("file_name, fixture", [
    ("honest-round.svg", "honest"),
    ("attack-defence-b.svg", "defence_b"),
])
def test_the_stored_picture_shows_every_message_of_its_scenario(request, file_name, fixture):
    """scripts/show_round.py: the two pictures held in docs/figures."""
    svg = (FIGURES / file_name).read_text(encoding="utf-8")
    text = "\n".join(texts_of(svg))
    for name in set(names(request.getfixturevalue(fixture)[1])):
        assert name in text
    assert ("different per client" in text) is (fixture == "defence_b")


# --- scripts/show_round.py


def show_round(cwd, *args):
    """Run the script with empty standard input and no keys anywhere it could look."""
    home = cwd / "empty-home"
    home.mkdir(exist_ok=True)
    environment = dict(os.environ, HOME=str(cwd), SECAGG_HOME=str(home),
                       PYTHONDONTWRITEBYTECODE="1")
    return subprocess.run(
        [sys.executable, str(SCRIPT), *map(str, args)],
        cwd=cwd, env=environment, input="", capture_output=True, text=True, timeout=60,
    )


def lines_of(output):
    return [line for line in output.splitlines() if line.strip()]


@pytest.fixture(scope="module")
def default_run(tmp_path_factory):
    base = tmp_path_factory.mktemp("show-default")
    return base, show_round(base)


@pytest.fixture(scope="module")
def stopped_run(tmp_path_factory):
    return show_round(tmp_path_factory.mktemp("show-stopped"), "--scenario", "attack-defence-b")


def test_the_script_runs_the_honest_round_by_default(default_run):
    """scripts/show_round.py: the table and a line with the outcome."""
    _, run = default_run
    assert run.returncode == 0, run.stderr
    for name in HONEST_NAMES:
        assert name in run.stdout
    assert "same for all" in run.stdout
    assert any("completed" in line.lower() for line in lines_of(run.stdout))


def test_the_script_needs_no_key_file(default_run):
    """scripts/show_round.py: it reads no key file."""
    base, run = default_run
    assert run.returncode == 0, run.stderr
    assert list((base / "empty-home").iterdir()) == []
    assert not (base / ".secagg").exists()


def test_the_script_says_that_a_stopped_round_aborted(stopped_run):
    """scripts/show_round.py: the outcome line."""
    assert stopped_run.returncode == 0, stopped_run.stderr
    assert any("aborted" in line.lower() for line in lines_of(stopped_run.stdout))
    assert "DIFFERENT per client" in stopped_run.stdout


def test_the_script_writes_the_picture(tmp_path):
    """scripts/show_round.py: --svg FILE."""
    run = show_round(tmp_path, "--svg", tmp_path / "round.svg")
    assert run.returncode == 0, run.stderr
    svg = (tmp_path / "round.svg").read_text(encoding="utf-8")
    assert ET.fromstring(svg).tag == f"{SVG}svg"


def test_the_script_refuses_an_unknown_scenario_with_one_line(tmp_path):
    """scripts/show_round.py: exit status 1 and a one-line message."""
    run = show_round(tmp_path, "--scenario", "no-such-scenario")
    output = run.stdout + run.stderr
    assert run.returncode == 1, output
    assert "Traceback" not in output
    assert len(lines_of(output)) == 1, output


def test_the_script_fails_cleanly_when_the_picture_cannot_be_written(tmp_path):
    """scripts/show_round.py: exit status 1 and a one-line message."""
    run = show_round(tmp_path, "--svg", tmp_path / "missing" / "round.svg")
    assert run.returncode == 1, run.stdout + run.stderr
    assert "Traceback" not in run.stdout + run.stderr
    assert len(lines_of(run.stderr)) <= 1, run.stderr
    assert not (tmp_path / "missing").exists()


def test_an_honest_signed_round_shows_the_same_round_message_for_all():
    """Interface, traced_round: the comparison leaves out the server's randomised signature."""
    outcome, steps = traced_round("honest-signed")
    round_msg = [step for step in steps if step.message == "ROUND_MSG"]
    assert outcome.completed is True
    assert [step.same_bytes for step in round_msg] == [True]
