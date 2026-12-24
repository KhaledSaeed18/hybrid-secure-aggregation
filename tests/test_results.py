"""results.py: the comparison that the demonstration and the web page share."""
import dataclasses

import numpy as np
import pytest

from secagg.attack import ATTACKED_POSITIONS
from secagg.cohort import Cohort
from secagg.params import D
from secagg.results import ScenarioResult, as_expected, compare, found_by_attack

RNG = np.random.default_rng(20261223)
FIVE = Cohort(5)
CLIENT_IDS = FIVE.ids


@pytest.fixture
def updates():
    return {i: RNG.integers(0, 2**32, D, dtype=np.uint32) for i in CLIENT_IDS}


def total(updates, ids=CLIENT_IDS):
    return sum((updates[i] for i in ids), np.zeros(D, np.uint32))


def test_the_true_sum_is_recognised(updates):
    result = compare("honest", 1, 5, None, [total(updates)], [updates], FIVE, local_steps=1)
    assert result.completed and result.sum_equals_true_sum is True
    assert result.sum_equals_target_update is None and result.reconstructed is None


def test_one_wrong_unit_at_one_position_is_noticed(updates):
    raw_sum = total(updates)
    raw_sum[D - 1] += np.uint32(1)
    result = compare("honest", 1, 5, None, [raw_sum], [updates], FIVE, local_steps=1)
    assert result.sum_equals_true_sum is False


def test_an_aborted_round_has_nothing_to_compare(updates):
    result = compare("attack-defence-b", 1, 0, None, [None], [{}], FIVE, local_steps=1)
    assert not result.completed
    assert result.sum_equals_true_sum is None and result.sum_equals_target_update is None


def test_only_the_survivors_count(updates):
    survivors = (1, 3, 4)
    raw_sum = total(updates, survivors)
    present = {i: updates[i] for i in survivors}
    result = compare(
        "recovery-two-missing", 1, 3, survivors, [raw_sum], [present], FIVE, local_steps=1
    )
    assert result.sum_equals_true_sum is True and result.survivors == survivors
    result = compare("recovery", 1, 5, CLIENT_IDS, [raw_sum], [updates], FIVE, local_steps=1)
    assert result.sum_equals_true_sum is False


def test_the_target_is_compared_only_where_the_attack_reaches(updates):
    """Suppression cannot remove the b2 values of the others, the last ten positions."""
    raw_sum = updates[2].copy()
    raw_sum[ATTACKED_POSITIONS.stop:] += np.uint32(1)
    result = compare("attack", 2, 5, None, [raw_sum], [updates], FIVE, local_steps=1)
    assert result.sum_equals_target_update is True
    result = compare("lr-attack", 2, 5, None, [raw_sum], [updates], FIVE, local_steps=1)
    assert result.sum_equals_target_update is False
    raw_sum[ATTACKED_POSITIONS.stop - 1] += np.uint32(1)
    result = compare("attack", 2, 5, None, [raw_sum], [updates], FIVE, local_steps=1)
    assert result.sum_equals_target_update is False


def test_what_an_attack_looks_at(updates):
    first, second = total(updates), total(updates, (1, 2, 4, 5))
    assert found_by_attack(None, [first]) is None
    assert found_by_attack("suppression", [None]) is None
    assert found_by_attack("suppression", [first]) is first
    assert np.array_equal(found_by_attack("difference", [first, second]), updates[3])
    assert found_by_attack("difference", [None, second]) is None
    assert found_by_attack("difference", [first, None]) is None


GOOD_ATTACK = ScenarioResult("attack", True, 5, True, True, 0.0, cohort=FIVE)


@pytest.mark.parametrize("change", [
    {"completed": False}, {"uploads": 4}, {"sum_equals_true_sum": False},
    {"sum_equals_target_update": False}, {"reconstruction_error": 0.5},
], ids=lambda change: next(iter(change)))
def test_every_field_of_a_verdict_matters(change):
    assert as_expected(GOOD_ATTACK)
    assert not as_expected(dataclasses.replace(GOOD_ATTACK, **change))
