"""replay.py: one scenario as data for the web page (design section 12c, rule DS-25)."""
import json

import numpy as np
import pytest

from secagg import identity
from secagg import replay as replay_module
from secagg.data import default_sample
from secagg.identity import generate_signing_key
from secagg.replay import NOTES, RIGGED_NOTE, catalogue, replay
from secagg.scenarios import SCENARIOS
from secagg.trace import Step
from secagg.wire import MsgType

IDS = [1, 2, 3, 4, 5]
TARGET = 2


@pytest.fixture(scope="module")
def run_of():
    """Return a function that replays a scenario once. Six RSA keys serve all of them."""
    keys = [generate_signing_key() for _ in range(6)]
    results = {}

    def run(name):
        if name not in results:
            with pytest.MonkeyPatch.context() as patch:
                supply = iter(keys)
                patch.setattr(identity, "generate_signing_key", lambda: next(supply))
                results[name] = replay(name, TARGET)
        return results[name]

    return run


def messages(run):
    return [step["message"] for step in run["steps"]]


def pair_states(run):
    return {tuple(pair["clients"]): pair["state"] for pair in run["pairs"]}


def test_the_catalogue_lists_every_scenario_with_its_settings():
    entries = {entry["name"]: entry for entry in catalogue()}
    assert list(entries) == list(SCENARIOS)
    for name, scenario in SCENARIOS.items():
        for field in ("title", "attack", "defence_a", "defence_b", "rounds"):
            assert entries[name][field] == getattr(scenario, field)
    assert entries["attack"]["group"] == "Attack and defences"
    assert entries["honest-signed"]["group"] == "Signed evidence"
    assert entries["recovery"]["group"] == "Dropout recovery"


@pytest.mark.parametrize("name", SCENARIOS)
def test_every_scenario_gives_the_expected_verdict_and_plain_json(run_of, name):
    run = run_of(name)
    assert run["result"]["as_expected"] is True
    assert json.loads(json.dumps(run, allow_nan=False)) == json.loads(json.dumps(run))
    assert run["scenario"]["name"] == name and run["target"] == TARGET
    assert run["conclusion"] and "should not happen" not in run["conclusion"]
    assert all(step["note"] for step in run["steps"])


@pytest.mark.parametrize("name", SCENARIOS)
def test_an_answer_holds_only_the_documented_fields(run_of, name):
    """DS-25: nothing else can slip in, so no key, mask or secret does."""
    run = run_of(name)
    assert set(run) == {"scenario", "target", "steps", "clients", "pairs", "result", "rebuilt",
                        "conclusion"}
    for step in run["steps"]:
        assert set(step) == {"message", "from_server", "clients", "size", "same", "note"}
    for client in run["clients"]:
        assert set(client) == {"id", "image", "upload", "state", "rigged"}
    for pair in run["pairs"]:
        assert set(pair) == {"clients", "state"}
    assert set(run["result"]) == {
        "scenario", "completed", "uploads", "sum_equals_true_sum", "sum_equals_target_update",
        "reconstruction_error", "evidence_records", "survivors", "images_rebuilt",
        "images_expected", "as_expected",
    }


def test_an_honest_round(run_of):
    run = run_of("honest")
    assert messages(run) == ["ROUND_START", "KEY_ADVERT", "KEY_LIST", "ROUND_MSG", "FINGERPRINT",
                             "FINGERPRINT_LIST", "MASKED_UPDATE", "RESULT"]
    assert [step["from_server"] for step in run["steps"]] == [
        True, False, True, True, False, True, False, True]
    assert all(step["clients"] == IDS for step in run["steps"])
    assert set(pair_states(run).values()) == {"cancel"} and len(run["pairs"]) == 10
    assert all(c["state"] == "uploaded" and not c["rigged"] for c in run["clients"])
    assert run["rebuilt"] is None
    assert "exact sum of 5 updates" in run["conclusion"]


def test_the_pictures_are_the_samples_and_the_uploads_look_like_noise(run_of):
    for client in run_of("honest")["clients"]:
        assert client["image"] == default_sample(client["id"])[0].tolist()
        upload = np.array(client["upload"])
        assert upload.shape == (784,) and upload.min() >= 0 and upload.max() <= 255
        # Uniform bytes: mean 127.5. The bound is more than ten standard deviations away.
        assert abs(upload.mean() - 127.5) < 30 and len(set(client["upload"])) > 150


@pytest.mark.parametrize("name", ["attack", "lr-attack", "recovery-difference"])
def test_a_successful_attack_shows_the_image_of_the_target(run_of, name):
    run = run_of(name)
    image, _ = default_sample(TARGET)
    assert np.abs(np.array(run["rebuilt"]) - image).max() < 0.01
    assert run["result"]["sum_equals_target_update"] is True


def test_the_attack_marks_the_clients_with_the_rigged_message(run_of):
    run = run_of("attack")
    assert [client["id"] for client in run["clients"] if client["rigged"]] == [1, 3, 4, 5]
    step = run["steps"][messages(run).index("ROUND_MSG")]
    assert step["same"] is False and step["note"] == RIGGED_NOTE
    # Without defence A the masks cancel although the messages differ. That is the attack.
    assert set(pair_states(run).values()) == {"cancel"}
    assert "client 2" in run["conclusion"]


@pytest.mark.parametrize("name", ["attack-defence-a", "lr-attack-defence-a",
                                  "recovery-attack-defence-a"])
def test_defence_a_leaves_the_masks_of_the_target_and_noise(run_of, name):
    run = run_of(name)
    remaining = {pair for pair, state in pair_states(run).items() if state == "remain"}
    assert remaining == {(1, 2), (2, 3), (2, 4), (2, 5)}
    assert set(pair_states(run).values()) == {"remain", "cancel"}
    image, _ = default_sample(TARGET)
    assert np.abs(np.array(run["rebuilt"]) - image).mean() > 0.1
    assert "noise" in run["conclusion"]


@pytest.mark.parametrize("name", ["attack-defence-b", "attack-both", "lr-attack-defence-b",
                                  "attack-evidence", "recovery-attack-defence-b"])
def test_defence_b_stops_everybody_before_the_upload(run_of, name):
    run = run_of(name)
    assert "MASKED_UPDATE" not in messages(run) and messages(run)[-1] == "ABORT"
    assert all(c["state"] == "stopped" and c["upload"] is None for c in run["clients"])
    assert set(pair_states(run).values()) == {"none"} and run["rebuilt"] is None
    assert "learned nothing" in run["conclusion"]


def test_the_evidence_is_counted(run_of):
    assert run_of("attack-evidence")["result"]["evidence_records"] == 5
    assert "5 clients keep a record" in run_of("attack-evidence")["conclusion"]
    assert run_of("honest-signed")["result"]["evidence_records"] == 0
    assert run_of("honest")["result"]["evidence_records"] is None


def test_lost_clients(run_of):
    run = run_of("recovery-two-missing")
    assert [c["state"] for c in run["clients"]] == ["uploaded", "lost", "uploaded", "uploaded",
                                                    "lost"]
    states = pair_states(run)
    assert {pair for pair, state in states.items() if state == "cancel"} == {
        (1, 3), (1, 4), (3, 4)}
    assert states[(2, 5)] == states[(1, 2)] == "removed"
    # Three single messages of the trace are one step here.
    upload = run["steps"][messages(run).index("MASKED_UPDATE")]
    assert upload["clients"] == [1, 3, 4]
    assert "exact sum of 3 updates" in run["conclusion"]


def test_a_client_lost_after_its_upload_stays_in_the_sum(run_of):
    run = run_of("recovery-lost-after-upload")
    assert run["clients"][3]["state"] == "lost" and run["clients"][3]["upload"] is not None
    assert set(pair_states(run).values()) == {"cancel"}


def test_three_lost_clients_end_the_round(run_of):
    run = run_of("recovery-three-missing")
    assert "Too many clients were lost" in run["conclusion"]
    assert set(pair_states(run).values()) == {"none"}


def test_the_client_that_the_server_leaves_out_did_upload(run_of):
    target = run_of("recovery-difference")["clients"][TARGET - 1]
    assert target["state"] == "left out" and target["upload"] is None


def test_there_is_a_note_for_every_message_of_a_round():
    assert set(NOTES) == {msg_type.name for msg_type in MsgType} - {"HELLO"}


def test_the_same_client_twice_is_not_one_step(monkeypatch):
    """Only messages of different clients are put together."""
    single = Step("client1", "server", "ABORT", 9, 1, None)
    other = Step("client2", "server", "ABORT", 9, 1, None)
    playback = type("Playback", (), {"steps": [single, other, single]})
    settings = SCENARIOS["honest"]
    assert [s["clients"] for s in replay_module._steps(settings, playback)] == [[1, 2], [1]]


@pytest.mark.parametrize("arguments", [("no-such-scenario", 1), ("honest", 0), ("honest", 6)])
def test_an_unknown_scenario_or_target_is_refused(arguments):
    with pytest.raises(ValueError):
        replay(*arguments)
