"""With five clients every message is the same as before the number could be chosen.

Design section 2 ("With five clients") and section 13. The hashes in data/five_clients.json were
recorded with the code of the last commit before the extension, before any of it was changed:

    ../.venv/bin/python tests/test_five_clients_unchanged.py --record

For this test every source of randomness gives a fixed sequence that starts again with each
scenario, and signing is replaced by a fixed function of the signed bytes, because RSA-PSS draws
its salt inside the library. No key is stored: the signing keys are made in memory and are never
part of a message.
"""

import hashlib
import itertools
import json
import pathlib
import sys
import types

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from cryptography.hazmat.primitives.asymmetric import dh  # noqa: E402

import secagg.client as client_module  # noqa: E402
import secagg.evidence as evidence_module  # noqa: E402
import secagg.fingerprints as fingerprints_module  # noqa: E402
import secagg.kex as kex_module  # noqa: E402
import secagg.recovery as recovery_module  # noqa: E402
import secagg.shamir as shamir_module  # noqa: E402
from secagg.client import Client  # noqa: E402
from secagg.group15 import G, P  # noqa: E402
from secagg.scenarios import SCENARIOS  # noqa: E402
from secagg.server import Server  # noqa: E402
from secagg.trace import play_scenario  # noqa: E402

RECORDING = pathlib.Path(__file__).parent / "data" / "five_clients.json"
SIGNING_MODULES = (kex_module, fingerprints_module, recovery_module, evidence_module)


def _sequence(label: bytes):
    """Return a function that gives the next n bytes of a fixed sequence."""
    counter = itertools.count()

    def draw(n: int) -> bytes:
        out = b""
        while len(out) < n:
            out += hashlib.sha256(label + next(counter).to_bytes(8, "big")).digest()
        return out[:n]

    return draw


def _fake_sign(private_key, message: bytes) -> bytes:
    return hashlib.sha256(b"signature" + message).digest() * 12  # 384 bytes, like RSA-3072


def _fake_verify(public_key, message: bytes, signature: bytes) -> bool:
    return signature == _fake_sign(None, message)


def _install(monkeypatch) -> None:
    """Replace every source of randomness by its own fixed sequence, and signing."""
    dh_draw = _sequence(b"dh")
    numbers = kex_module._dh_numbers()

    def fixed_dh_key():
        x = int.from_bytes(dh_draw(40), "big") % (P - 3) + 2
        public = dh.DHPublicNumbers(pow(G, x, P), numbers)
        return dh.DHPrivateNumbers(x, public).private_key()

    below_draw = _sequence(b"randbelow")
    monkeypatch.setattr(client_module, "new_dh_key", fixed_dh_key)
    # One sequence for the whole process: client.py and recovery.py share the os module.
    monkeypatch.setattr("os.urandom", _sequence(b"urandom"))
    monkeypatch.setattr(
        shamir_module, "secrets",
        types.SimpleNamespace(randbelow=lambda q: int.from_bytes(below_draw(400), "big") % q),
    )
    for module in SIGNING_MODULES:
        monkeypatch.setattr(module, "sign", _fake_sign)
        monkeypatch.setattr(module, "verify", _fake_verify)


def _digest_of(name: str, monkeypatch) -> dict:
    """Run one scenario and hash every message in both directions, in the order handled."""
    _install(monkeypatch)
    log = []
    client_handle, server_handle = Client.handle, Server.handle

    def on_client(self, msg_type, body):
        log.append((f"server>client{self.client_id}", int(msg_type), body))
        return client_handle(self, msg_type, body)

    def on_server(self, client_id, msg_type, body):
        log.append((f"client{client_id}>server", int(msg_type), body))
        return server_handle(self, client_id, msg_type, body)

    monkeypatch.setattr(Client, "handle", on_client)
    monkeypatch.setattr(Server, "handle", on_server)
    target = 2 if SCENARIOS[name].attack else 1
    playback = play_scenario(name, target_id=target, seed=0)
    digest = hashlib.sha256()
    for direction, msg_type, body in log:
        digest.update(direction.encode() + bytes([msg_type]) + len(body).to_bytes(4, "big") + body)
    return {"messages": len(log), "sha256": digest.hexdigest(),
            "completed": playback.outcome.completed}


# The scenarios that existed when the recording was made. Later ones add to SCENARIOS only.
RECORDED = sorted(name for name in SCENARIOS if name != "same-model")


@pytest.mark.parametrize("name", RECORDED)
def test_every_message_has_the_recorded_bytes(name, monkeypatch):
    recorded = json.loads(RECORDING.read_text())
    assert _digest_of(name, monkeypatch) == recorded[name]


def test_every_scenario_was_recorded():
    assert sorted(json.loads(RECORDING.read_text())) == RECORDED


if __name__ == "__main__" and sys.argv[1:] == ["--record"]:
    patch = pytest.MonkeyPatch()
    result = {}
    for scenario in RECORDED:
        with pytest.MonkeyPatch.context() as patch:
            result[scenario] = _digest_of(scenario, patch)
    RECORDING.write_text(json.dumps(result, indent=1, sort_keys=True) + "\n")
    print(f"recorded {len(result)} scenarios in {RECORDING}")
