"""The scenarios of the demonstration as data (design specification, sections 11 to 12d)."""

from dataclasses import dataclass

from secagg.attack import DIFFERENCE, SAME_MODEL
from secagg.cohort import Cohort
from secagg.params import MAX_CLIENTS, MIN_CLIENTS

LEARNING_RATE = 0.1
ALL_SIZES = tuple(range(MIN_CLIENTS, MAX_CLIENTS + 1))  # 3 to 7
RECOVERY_SIZES = tuple(range(MIN_CLIENTS + 1, MAX_CLIENTS + 1))  # recovery needs four or more
ROUND = 0  # the first round; every scenario starts new processes, and all but one run one round


@dataclass(frozen=True)
class Scenario:
    """The settings of one row of the table in section 11."""

    title: str
    attack: str | None  # None, "suppression", "learning_rate", "difference" or "same_model"
    defence_a: bool
    defence_b: bool
    signed: bool = False  # signed round messages and evidence (section 12a)
    recovery: bool = False  # dropout recovery (section 12b)
    # Clients that stop like a crashed process, before or after their upload.
    lost_before_upload: tuple[int, ...] = ()
    lost_after_upload: tuple[int, ...] = ()
    # The numbers of clients for which the scenario is defined. A scenario with fixed missing
    # clients is offered only where its title is true (design section 11).
    sizes: tuple[int, ...] = ALL_SIZES

    def check_cohort(self, cohort: Cohort) -> None:
        """Raise ValueError, naming the numbers it is for, unless the scenario fits the cohort."""
        if cohort.n not in self.sizes:
            sizes = ", ".join(str(n) for n in self.sizes)
            raise ValueError(f"this scenario is defined for {sizes} clients, not for {cohort.n}")

    @property
    def rounds(self) -> int:
        """How many rounds the scenario needs."""
        return 2 if self.attack == DIFFERENCE else 1

    def expected_survivors(self, cohort: Cohort, target_id: int = 1) -> tuple[int, ...]:
        """Return the clients whose updates should be in the sum of the last round."""
        lost = set(self.lost_before_upload)
        if self.attack == DIFFERENCE:
            lost.add(target_id)
        return tuple(i for i in cohort.ids if i not in lost)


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
        "Dropout recovery, nobody missing", None, True, True, recovery=True,
        sizes=RECOVERY_SIZES,
    ),
    "recovery-one-missing": Scenario(
        "Dropout recovery, one client lost before its upload", None, True, True,
        recovery=True, lost_before_upload=(3,), sizes=RECOVERY_SIZES,
    ),
    "recovery-two-missing": Scenario(
        "Dropout recovery, two clients lost before their uploads", None, True, True,
        recovery=True, lost_before_upload=(2, 5), sizes=(5, 6, 7),
    ),
    "recovery-three-missing": Scenario(
        "Dropout recovery, three clients lost: too many", None, True, True,
        recovery=True, lost_before_upload=(1, 3, 4), sizes=(4, 5, 6),
    ),
    "recovery-lost-after-upload": Scenario(
        "Dropout recovery, one client lost after its upload", None, True, True,
        recovery=True, lost_after_upload=(4,), sizes=RECOVERY_SIZES,
    ),
    "recovery-attack-defence-a": Scenario(
        "Suppression attack with recovery on, defence A", "suppression", True, False,
        recovery=True, sizes=RECOVERY_SIZES,
    ),
    "recovery-attack-defence-b": Scenario(
        "Suppression attack with recovery on, defence B", "suppression", False, True,
        recovery=True, sizes=RECOVERY_SIZES,
    ),
    "recovery-difference": Scenario(
        "A limit of recovery: the difference of two sums", DIFFERENCE, True, True,
        recovery=True, sizes=RECOVERY_SIZES,
    ),
    "same-model": Scenario(
        "Same rigged model for everyone, both defences", SAME_MODEL, True, True
    ),
}
