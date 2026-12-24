"""What a scenario has shown: the comparison of the numbers and the expected results.

The demonstration with real processes and the web page both use it, so they cannot judge the
same round differently (design specification, section 11).
"""

from dataclasses import dataclass, field

import numpy as np

from secagg.attack import (
    ATTACKED_POSITIONS,
    DIFFERENCE,
    difference_of_sums,
    reconstruct_input,
    recover_target_update,
)
from secagg.cohort import Cohort
from secagg.data import default_sample
from secagg.encoding import add_mod
from secagg.scenarios import LEARNING_RATE, SCENARIOS

# The rebuilt pixels differ from the real ones only by the rounding of the fixed-point
# encoding (section 8). One percent of the pixel range [0, 1] is far above that.
MAX_RECONSTRUCTION_ERROR = 0.01


@dataclass
class ScenarioResult:
    """What one scenario produced."""

    scenario: str
    completed: bool
    uploads: int  # how many masked updates the server received
    sum_equals_true_sum: bool | None = None  # None when there is no sum
    sum_equals_target_update: bool | None = None  # None when there is no sum or no attack
    reconstruction_error: float | None = None  # largest pixel error; None unless it worked
    reconstructed: np.ndarray | None = None  # the rebuilt 784 values, when available
    evidence_records: int | None = None  # valid records written; None if not signed
    survivors: tuple[int, ...] | None = None  # updates in the sum; None without recovery or sum
    # Required: the expected numbers depend on it, and a forgotten value must not mean five.
    cohort: Cohort = field(kw_only=True)


def compare(
    name: str, target_id: int, uploads: int, survivors, sums, updates, cohort: Cohort
) -> ScenarioResult:
    """Compare the server's sum with the updates the clients really used.

    sums holds the raw sum of every round, or None for an aborted one. updates holds, for
    every round, the encoded update of each client by its id. survivors are the clients that
    the server counted, or None for all of them.

    The comparisons are exact integer equalities, with no tolerance (section 8).
    """
    scenario = SCENARIOS[name]
    result = ScenarioResult(
        name, completed=False, uploads=uploads, survivors=survivors, cohort=cohort
    )
    raw_sum = sums[-1]
    if raw_sum is None:
        return result  # the round was aborted
    result.completed = True
    counted = [updates[-1][client_id] for client_id in survivors or cohort.ids]
    result.sum_equals_true_sum = np.array_equal(raw_sum, add_mod(counted))

    found = found_by_attack(scenario.attack, sums)
    if found is not None:
        # The suppression attack cannot remove the other clients' b2 values (section 10).
        positions = ATTACKED_POSITIONS if scenario.attack == "suppression" else slice(None)
        _compare_with_target(result, found, updates[0][target_id], target_id, positions)
    return result


def found_by_attack(attack: str | None, sums) -> np.ndarray | None:
    """Return the numbers that an attacking server looks at, or None if it has none."""
    if attack is None or sums[-1] is None:
        return None
    if attack == DIFFERENCE:
        # The first sum minus the second.
        return None if sums[0] is None else difference_of_sums(sums[0], sums[-1])
    return sums[-1]


def _compare_with_target(
    result: ScenarioResult, found: np.ndarray, target_update: np.ndarray, target_id: int, positions
) -> None:
    """Note whether the attack has found the target's update, and if so rebuild its image."""
    result.sum_equals_target_update = np.array_equal(found[positions], target_update[positions])
    if result.sum_equals_target_update:
        # From here on only `found` is used, which is all that a real server has.
        rebuilt = reconstruct_input(recover_target_update(found), LEARNING_RATE)
        real_image, _ = default_sample(target_id)
        result.reconstructed = rebuilt
        result.reconstruction_error = float(np.abs(rebuilt - real_image).max())


def as_expected(result: ScenarioResult, target_id: int = 1) -> bool:
    """Say whether a result is the one that section 11, 12a or 12b gives.

    The target matters only for recovery-difference, where it is the client left out.
    """
    scenario = SCENARIOS[result.scenario]
    cohort = result.cohort
    if scenario.signed:
        # Section 12a: every client can prove the attack, and an honest server leaves nothing.
        expected_records = 0 if scenario.attack is None else cohort.n
        if result.evidence_records != expected_records:
            return False
    if scenario.recovery and result.completed:
        if result.survivors != scenario.expected_survivors(cohort, target_id):
            return False
    if scenario.attack == DIFFERENCE:
        # The limit that section 12b states: this is expected to work.
        return (
            result.uploads == cohort.n - 1
            and result.sum_equals_true_sum is True
            and result.sum_equals_target_update is True
            and result.reconstruction_error <= MAX_RECONSTRUCTION_ERROR
        )
    if scenario.attack is not None and scenario.defence_b:
        # The fingerprints differ, so every client stops before it uploads.
        return not result.completed and result.uploads == 0
    expected_uploads = len(scenario.expected_survivors(cohort, target_id))
    if expected_uploads < cohort.threshold:
        # The server may give up before the last upload arrives, so their number can vary.
        return not result.completed and result.uploads <= expected_uploads
    if not result.completed or result.uploads != expected_uploads:
        return False
    if scenario.attack is None:
        return result.sum_equals_true_sum is True
    if scenario.defence_a:
        # The masks between the target and the others do not cancel.
        return result.sum_equals_true_sum is False and result.sum_equals_target_update is False
    # No defence: the masks cancel and the sum is the target's update.
    return (
        result.sum_equals_true_sum is True
        and result.sum_equals_target_update is True
        and result.reconstruction_error <= MAX_RECONSTRUCTION_ERROR
    )
