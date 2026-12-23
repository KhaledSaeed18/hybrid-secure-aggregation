"""The scenarios of the demonstration as data (design specification, sections 11 to 12b)."""

from dataclasses import dataclass

from secagg.attack import DIFFERENCE
from secagg.params import CLIENT_IDS

LEARNING_RATE = 0.1
ROUND = 0  # the first round; every scenario starts new processes, and all but one run one round


@dataclass(frozen=True)
class Scenario:
    """The settings of one row of the table in section 11."""

    title: str
    attack: str | None  # None, "suppression", "learning_rate" or "difference"
    defence_a: bool
    defence_b: bool
    signed: bool = False  # signed round messages and evidence (section 12a)
    recovery: bool = False  # dropout recovery (section 12b)
    # Clients that stop like a crashed process, before or after their upload.
    lost_before_upload: tuple[int, ...] = ()
    lost_after_upload: tuple[int, ...] = ()

    @property
    def rounds(self) -> int:
        """How many rounds the scenario needs."""
        return 2 if self.attack == DIFFERENCE else 1

    def expected_survivors(self, target_id: int = 1) -> tuple[int, ...]:
        """Return the clients whose updates should be in the sum of the last round."""
        lost = set(self.lost_before_upload)
        if self.attack == DIFFERENCE:
            lost.add(target_id)
        return tuple(i for i in CLIENT_IDS if i not in lost)


SCENARIOS = {
    "honest": Scenario("Honest server, both defences on", None, True, True),
    "attack": Scenario("Suppression attack, no defence", "suppression", False, False),
    "attack-defence-a": Scenario("Suppression attack, defence A", "suppression", True, False),
    "attack-defence-b": Scenario("Suppression attack, defence B", "suppression", False, True),
    "attack-both": Scenario("Suppression attack, both defences", "suppression", True, True),
    "lr-attack": Scenario("Learning-rate attack, no defence", "learning_rate", False, False),
    "lr-attack-defence-a": Scenario(
        "Learning-rate attack, defence A", "learning_rate", True, False
    ),
    "lr-attack-defence-b": Scenario(
        "Learning-rate attack, defence B", "learning_rate", False, True
    ),
    "honest-signed": Scenario(
        "Honest server, signed round messages", None, True, True, signed=True
    ),
    "attack-evidence": Scenario(
        "Suppression attack, signed round messages", "suppression", True, True, signed=True
    ),
    "recovery": Scenario(
        "Dropout recovery, nobody missing", None, True, True, recovery=True
    ),
    "recovery-one-missing": Scenario(
        "Dropout recovery, one client lost before its upload", None, True, True,
        recovery=True, lost_before_upload=(3,),
    ),
    "recovery-two-missing": Scenario(
        "Dropout recovery, two clients lost before their uploads", None, True, True,
        recovery=True, lost_before_upload=(2, 5),
    ),
    "recovery-three-missing": Scenario(
        "Dropout recovery, three clients lost: too many", None, True, True,
        recovery=True, lost_before_upload=(1, 3, 4),
    ),
    "recovery-lost-after-upload": Scenario(
        "Dropout recovery, one client lost after its upload", None, True, True,
        recovery=True, lost_after_upload=(4,),
    ),
    "recovery-attack-defence-a": Scenario(
        "Suppression attack with recovery on, defence A", "suppression", True, False,
        recovery=True,
    ),
    "recovery-attack-defence-b": Scenario(
        "Suppression attack with recovery on, defence B", "suppression", False, True,
        recovery=True,
    ),
    "recovery-difference": Scenario(
        "A limit of recovery: the difference of two sums", DIFFERENCE, True, True,
        recovery=True,
    ),
}
