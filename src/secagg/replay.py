"""One run of a scenario as plain data for the web page (design specification, section 12c).

Everything here is taken from a real round. No key, mask or shared secret is part of it. The
sample pictures are, because the page compares them with what the server has found. The page
shows five clients (trace.VIEW_COHORT), and its texts say so.
"""

from dataclasses import asdict
from itertools import combinations

import numpy as np

from secagg.attack import DIFFERENCE, SAME_MODEL, reconstruct_input, recover_target_update
from secagg.data import IMAGE_SIDE, default_sample
from secagg.local import SERVER, client_name
from secagg.params import DEFAULT_LOCAL_STEPS
from secagg.results import ScenarioResult, as_expected, compare, found_by_attack
from secagg.scenarios import LEARNING_RATE, SCENARIOS, Scenario
from secagg.trace import CLIENTS, VIEW_COHORT, Playback, play_scenario
from secagg.wire import MsgType

PIXELS = IMAGE_SIDE * IMAGE_SIDE

NOTES = {
    "ROUND_START": "The server opens the round and names its number.",
    "KEY_ADVERT": "Each client sends a fresh Diffie-Hellman public value, signed with its RSA key.",
    "KEY_LIST": "The server passes all five values on. Each client checks the signatures and "
                "shares a secret with each of the other four.",
    "SHARES": "Each client splits the secrets behind its masks into five shares, encrypted for "
              "one receiver each. Any three shares rebuild a secret.",
    "SHARE_LIST": "The server passes the encrypted shares on. It cannot read them.",
    "ROUND_MSG": "The server sends the model and the learning rate. Every client got the same.",
    "FINGERPRINT": "Each client signs a hash of the round message that it received.",
    "FINGERPRINT_LIST": "Each client compares the five fingerprints before it uploads anything.",
    "MASKED_UPDATE": "Each client does one training step on its image, adds its masks and "
                     "uploads the result. To the server it looks like noise.",
    "SURVIVORS": "The server names the clients whose updates arrived.",
    "SURVIVOR_SIG": "Each remaining client signs that list.",
    "UNMASK_REQUEST": "The server shows the signatures and asks for the shares that remove the "
                      "masks that are left.",
    "UNMASK_SHARES": "Each client sends one share for every client: for the pair masks of a "
                     "missing one, or for the self mask of the others, never both.",
    "RESULT": "The server sends the sum of the updates back.",
    "ABORT": "The round is over for this side, and nothing more is sent.",
}
RIGGED_NOTE = "The server sends a model and a learning rate, but not the same to every client."
SAME_MODEL_NOTE = (
    "Every client receives the same model, so the fingerprints agree. The model is rigged: its "
    "hidden units sort the clients by one number computed from their image."
)


def catalogue() -> list[dict]:
    """Return the name, the title, the group and the settings of every scenario."""
    return [_describe(name, scenario) for name, scenario in SCENARIOS.items()]


def replay(scenario: str, target_id: int = 1) -> dict:
    """Run a scenario in this process and return what the page shows of it."""
    playback = play_scenario(scenario, target_id=target_id)
    settings = SCENARIOS[scenario]
    outcome = playback.outcome
    survivors = outcome.survivors if settings.recovery else None
    result = compare(
        scenario, target_id, len(outcome.uploads), survivors, playback.sums, playback.updates,
        VIEW_COHORT, local_steps=DEFAULT_LOCAL_STEPS,
    )
    result.evidence_records = playback.evidence
    return {
        "scenario": _describe(scenario, settings),
        "target": target_id,
        "steps": _steps(settings, playback),
        "clients": [_client(client_id, target_id, playback) for client_id in VIEW_COHORT.ids],
        "pairs": _pairs(settings, playback),
        "result": _result(result, target_id),
        "rebuilt": _rebuilt(settings, playback, result),
        "conclusion": _conclusion(settings, result, target_id),
    }


def _describe(name: str, scenario: Scenario) -> dict:
    """Return the settings that the page shows."""
    if scenario.attack == SAME_MODEL:
        group = "A limit of both defences"
    elif scenario.recovery:
        group = "Dropout recovery"
    else:
        group = "Signed evidence" if scenario.signed else "Attack and defences"
    return {
        "name": name,
        "title": scenario.title,
        "group": group,
        "attack": scenario.attack,
        "defence_a": scenario.defence_a,
        "defence_b": scenario.defence_b,
        "rounds": scenario.rounds,
    }


def _steps(settings: Scenario, playback: Playback) -> list[dict]:
    """Return the messages in order. Neighbouring single messages of one kind become one step."""
    id_of = {client_name(client_id): client_id for client_id in VIEW_COHORT.ids}
    steps = []
    for step in playback.steps:
        from_server = step.sender == SERVER
        client = step.receiver if from_server else step.sender
        ids = list(VIEW_COHORT.ids) if client == CLIENTS else [id_of[client]]
        note = RIGGED_NOTE if _is_rigged(step) else NOTES[step.message]
        if step.message == "ROUND_MSG" and settings.attack == SAME_MODEL:
            note = SAME_MODEL_NOTE
        new = {"message": step.message, "from_server": from_server, "size": step.size,
               "same": step.same_bytes, "note": note}
        last = steps[-1] if steps else {}
        if new.items() <= last.items() and not set(ids) & set(last["clients"]):
            last["clients"] += ids
        else:
            steps.append(new | {"clients": ids})
    return steps


def _is_rigged(step) -> bool:
    return step.message == "ROUND_MSG" and step.same_bytes is False


def _client(client_id: int, target_id: int, playback: Playback) -> dict:
    """Return the picture of a client, its upload as the server sees it, and how it ended."""
    outcome = playback.outcome
    image, _ = default_sample(client_id)
    upload = outcome.uploads.get(client_id)
    if client_id in outcome.dropped_clients:
        state = "lost"
    elif upload is not None:
        state = "uploaded"
    elif any(sender == client_name(client_id) and msg_type == MsgType.MASKED_UPDATE
             for sender, _, msg_type, _ in outcome.transcript):
        state = "left out"  # it did upload, but the server had gone on without it
    else:
        state = "stopped"
    received = playback.round_messages
    return {
        "id": client_id,
        "image": image.tolist(),
        # The top byte of each number is enough for a grey value.
        "upload": None if upload is None else (upload[:PIXELS] >> 24).tolist(),
        "state": state,
        "rigged": received.get(client_id) != received.get(target_id),
    }


def _pairs(settings: Scenario, playback: Playback) -> list[dict]:
    """Say for each pair of clients what became of the mask that the two share."""
    outcome = playback.outcome
    received = playback.round_messages

    def state(i, j):
        if outcome.raw_sum is None:
            return "none"
        if not {i, j} <= set(outcome.survivors):
            return "removed"
        # Defence A puts the fingerprint of the round message into the key of the mask.
        if settings.defence_a and received[i] != received[j]:
            return "remain"
        return "cancel"

    pairs = combinations(VIEW_COHORT.ids, 2)
    return [{"clients": [i, j], "state": state(i, j)} for i, j in pairs]


def _result(result: ScenarioResult, target_id: int) -> dict:
    """Return the numbers of the verdict. The picture is sent apart from them."""
    fields = asdict(result)
    del fields["reconstructed"]
    del fields["cohort"]  # always five on the page; the recorded rounds keep their form
    return fields | {"as_expected": as_expected(result, target_id)}


def _rebuilt(
    settings: Scenario, playback: Playback, result: ScenarioResult
) -> list[float] | None:
    """Return what the attack makes of the sum, also if a defence has made it useless."""
    if settings.attack == SAME_MODEL:
        # The image of the target's bin (section 12d); a mixture if it shares the bin.
        if result.reconstructed is None:
            return None
        return np.clip(result.reconstructed, 0.0, 1.0).round(3).tolist()
    found = found_by_attack(settings.attack, playback.sums)
    if found is None:
        return None
    try:
        picture = reconstruct_input(recover_target_update(found), LEARNING_RATE)
    except ValueError:
        return None  # the division has nothing to divide by
    return np.clip(picture, 0.0, 1.0).round(3).tolist()


def _conclusion(settings: Scenario, result: ScenarioResult, target_id: int) -> str:
    """Say in words what the numbers of this run show."""
    if not result.completed and settings.lost_before_upload:
        return (
            "Too many clients were lost: at least three must stay to remove the masks. The round "
            "was stopped, and the server has no sum."
        )
    if not result.completed:
        text = (
            "The fingerprints did not match, so every client stopped before its upload. "
            "The server has learned nothing."
        )
        if result.evidence_records:
            text += (
                f" {result.evidence_records} clients keep a record that proves that the server "
                "signed two different round messages."
            )
        return text
    if settings.attack == SAME_MODEL:
        return _same_model_conclusion(result, target_id)
    if result.sum_equals_target_update and settings.attack == DIFFERENCE:
        return (
            f"A stated limit of recovery: the server left client {target_id} out of the second "
            "round, and the difference of the two correct sums is its update. Both defences "
            "were on."
        )
    if result.sum_equals_target_update:
        return (
            "The masks cancel, but the rigged messages have emptied the other four updates. "
            f"The sum gives away the update of client {target_id}, and the server has rebuilt "
            "its image."
        )
    if settings.attack is not None:
        return (
            f"The masks between client {target_id} and the others are bound to different round "
            "messages, so they do not cancel. To the server the sum is noise."
        )
    if not result.sum_equals_true_sum:
        return "The sum is not the sum of the updates. This should not happen."
    counted = result.survivors or VIEW_COHORT.ids
    return (
        f"The masks are gone, and the server has the exact sum of {len(counted)} updates. "
        "It has not seen any single one of them."
    )


def _same_model_conclusion(result: ScenarioResult, target_id: int) -> str:
    """Say what the same-model attack has shown (section 12d)."""
    rebuilt = result.images_rebuilt or ()
    text = (
        "Both defences passed, because every client received the same model. The sum is "
        f"correct, and the server has still rebuilt the images of {len(rebuilt)} of the "
        f"{result.cohort.n} clients from it."
    )
    if target_id in rebuilt:
        return text + f" Client {target_id}'s image is among them."
    if result.reconstructed is not None:
        return text + f" Client {target_id} shares its bin, so its picture is a mixture."
    return text + f" Client {target_id} left no image."

