"""What a scenario has shown: the comparison of the numbers and the expected results.

The demonstration with real processes and the web page both use it, so they cannot judge the
same round differently (design specification, section 11).
"""

from dataclasses import dataclass, field

import numpy as np

from secagg.attack import (
    ATTACKED_POSITIONS,
    DIFFERENCE,
    SAME_MODEL,
    client_bin,
    difference_of_sums,
    rebuild_images,
    reconstruct_input,
    recover_target_update,
)
from secagg.cohort import Cohort
from secagg.data import default_sample
from secagg.encoding import add_mod, decode_sum
from secagg.params import N_HIDDEN, N_IN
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
    # The largest pixel error of the image shown, and that image; None if there is none.
    reconstruction_error: float | None = None
    reconstructed: np.ndarray | None = None
    evidence_records: int | None = None  # valid records written; None if not signed
    survivors: tuple[int, ...] | None = None  # updates in the sum; None without recovery or sum
    # Section 12d only: whose image is among the rebuilt ones, and whose should be (None with
    # several local steps, where the images are reported but not checked).
    images_rebuilt: tuple[int, ...] | None = None
    images_expected: tuple[int, ...] | None = None
    # Required: the expected numbers depend on it, and a forgotten value must not mean five.
    cohort: Cohort = field(kw_only=True)


def compare(
    name: str, target_id: int, uploads: int, survivors, sums, updates, cohort: Cohort, *,
    local_steps: int,
) -> ScenarioResult:
    """Compare the server's sum with the updates the clients really used.

    sums holds the raw sum of every round, or None for an aborted one. updates holds, for
    every round, the encoded update of each client by its id. survivors are the clients that
    the server counted, or None for all of them.

    The comparisons are exact integer equalities, with no tolerance (section 8). local_steps
    is the number the clients used; it has no default, so that a run of several steps is
    never judged as one of one step.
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

    if scenario.attack == SAME_MODEL:
        _compare_images(result, raw_sum, updates[-1], target_id, cohort, local_steps)
        return result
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


# The position of b1[0] in the flat vector: after W1 (section 9).
_FIRST_B1 = N_HIDDEN * N_IN


def _compare_images(
    result: ScenarioResult, raw_sum, updates, target_id: int, cohort: Cohort, local_steps: int
) -> None:
    """Note which images the same-model attack has rebuilt, and which it should have."""
    images = rebuild_images(decode_sum(raw_sum), LEARNING_RATE)
    samples = {client_id: default_sample(client_id)[0] for client_id in cohort.ids}
    result.images_rebuilt = tuple(
        client_id for client_id in cohort.ids
        if any(_error(image, samples[client_id]) <= MAX_RECONSTRUCTION_ERROR
               for image in images.values())
    )
    if local_steps == 1:
        result.images_expected = expected_images(updates, cohort)
    shown = images.get(client_bin(samples[target_id]))
    if shown is not None:
        result.reconstructed = shown
        result.reconstruction_error = _error(shown, samples[target_id])


def expected_images(updates, cohort: Cohort) -> tuple[int, ...]:
    """Return the clients that are alone in their bin, from their own samples and updates.

    Only the clients with an update count. First every client is dropped whose encoded update
    is zero at b1[0]: it activated no
    unit, or its share of d1 rounded to zero. Of the rest, those count whose bin no other one
    shares. The server knows none of this; the demonstration does.
    """
    visible = [i for i in cohort.ids if i in updates and updates[i][_FIRST_B1] != 0]
    bins = {i: client_bin(default_sample(i)[0]) for i in visible}
    return tuple(i for i in visible if list(bins.values()).count(bins[i]) == 1)


def _error(image: np.ndarray, real: np.ndarray) -> float:
    """Return the largest pixel error of an image."""
    return float(np.abs(image - real).max())


def as_expected(result: ScenarioResult, target_id: int = 1) -> bool:
    """Say whether a result is the one that section 11, 12a, 12b or 12d gives.

    The target matters only for recovery-difference, where it is the client left out.
    """
    scenario = SCENARIOS[result.scenario]
    cohort = result.cohort
    if scenario.attack == SAME_MODEL:
        # Section 12d: a stated limit. Nothing is noticed, and the images come out of a true sum.
        return (
            result.completed
            and result.uploads == cohort.n
            and result.sum_equals_true_sum is True
            and (not scenario.signed or result.evidence_records == 0)
            and (result.images_expected is None
                 or result.images_rebuilt == result.images_expected)
        )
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
