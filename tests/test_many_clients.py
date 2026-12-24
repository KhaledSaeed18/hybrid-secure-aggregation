"""Rounds with 3 to 7 clients, in one process (design specification, sections 2, 11 to 12b).

Every scenario runs for every number it is defined for and, for an attack, for every target.
The signing keys come from conftest, so that a run costs no key generation.
"""
import itertools
from dataclasses import replace

import numpy as np
import pytest

from secagg import trace
from secagg.attack import ATTACKED_POSITIONS, reconstruct_input, recover_target_update
from secagg.client import Client
from secagg.cohort import Cohort
from secagg.data import default_sample
from secagg.encoding import add_mod
from secagg.evidence import SIGNED_FINGERPRINT_BYTES, signed_roundmsg_bytes, verify_evidence
from secagg.fingerprints import FINGERPRINT_BYTES
from secagg.kex import ADVERT_BYTES
from secagg.local import run_round
from secagg.model import init_weights
from secagg import recovery as rec
from secagg.recovery import ADVERT2_BYTES
from secagg.results import as_expected, compare
from secagg.roundmsg import encode, roundmsg_bytes
from secagg.scenarios import ALL_SIZES, RECOVERY_SIZES, SCENARIOS
from secagg.server import Server
from secagg.training import check_rounds, max_difference, train_plain, train_secure
from secagg.wire import MsgType

RATE = 0.1
W1_AND_B1 = slice(0, 32 * 784 + 32)


@pytest.fixture(autouse=True)
def shared_keys(monkeypatch, all_signing_keys, outsider_key):
    """The scenarios take their keys from here instead of making new ones."""
    keys = {0: outsider_key, **all_signing_keys}
    monkeypatch.setattr(trace, "generate_signing_keys", lambda ids: {i: keys[i] for i in ids})


@pytest.fixture
def make_clients(all_signing_keys, roster_of):
    def make(n, defence_a=True, defence_b=True, *, recovery=False, server_key=None):
        roster = roster_of(n)
        return {i: Client(i, all_signing_keys[i], roster, default_sample(i),
                          defence_a=defence_a, defence_b=defence_b, recovery=recovery,
                          server_key=server_key)
                for i in roster.cohort.ids}
    return make


def targets(name, n):
    return range(1, n + 1) if SCENARIOS[name].attack else (1,)


CASES = [(n, name, target) for n in ALL_SIZES for name in SCENARIOS
         if n in SCENARIOS[name].sizes for target in targets(name, n)]


def test_every_number_has_cases():
    assert {n for n, _, _ in CASES} == set(ALL_SIZES)
    assert len(CASES) > 250


@pytest.mark.parametrize("n, name, target", CASES)
def test_every_scenario_ends_as_expected_for_every_number_and_target(n, name, target):
    """Sections 11 to 12b, for every n and target: the rows, the evidence, the survivors."""
    cohort = Cohort(n)
    playback = trace.play_scenario_with(cohort, name, target_id=target)
    outcome = playback.outcome
    settings = SCENARIOS[name]
    survivors = outcome.survivors if settings.recovery else None
    result = compare(name, target, len(outcome.uploads), survivors, playback.sums,
                     playback.updates, cohort, local_steps=1)
    result.evidence_records = playback.evidence
    assert as_expected(result, target), result
    messages = {parse_count(body) for body in playback.round_messages.values()}
    assert messages <= {n}  # every round message names the number


def parse_count(body):
    return body[20]  # after the magic and the round number


# --- the scenarios and the numbers they are for


def test_a_scenario_is_offered_exactly_where_its_title_is_true():
    """Section 11: the lost clients exist, and 'too many' is true only where it is."""
    for name, settings in SCENARIOS.items():
        lost = settings.lost_before_upload + settings.lost_after_upload
        expected = []
        for n in ALL_SIZES:
            cohort = Cohort(n)
            if settings.recovery and not cohort.allows_recovery:
                continue
            if any(i > n for i in lost):
                continue
            remaining = n - len(settings.lost_before_upload)
            if name == "recovery-three-missing" and remaining >= cohort.threshold:
                continue  # three would not be too many
            if name == "recovery-two-missing" and remaining < cohort.threshold:
                continue  # two would be too many
            expected.append(n)
        assert settings.sizes == tuple(expected), name


@pytest.mark.parametrize("name", SCENARIOS)
def test_a_scenario_for_another_number_is_refused(name):
    for n in set(ALL_SIZES) - set(SCENARIOS[name].sizes):
        with pytest.raises(ValueError, match="defined for"):
            trace.play_scenario_with(Cohort(n), name)
    with pytest.raises(ValueError):
        trace.play_scenario_with(Cohort(4), name, target_id=5)


# --- defence B stops the round for the right reason


B_CASES = [(n, name, target) for n, name, target in CASES
           if SCENARIOS[name].attack in ("suppression", "learning_rate")
           and SCENARIOS[name].defence_b]


@pytest.mark.parametrize("n, name, target", B_CASES)
def test_where_defence_b_stops_the_round_every_client_saw_a_different_message(
    monkeypatch, n, name, target
):
    """Section 13: a wrong number would also give no upload, so the reason is checked."""
    made = []

    class Watched(Client):
        def __init__(self, *arguments, **options):
            super().__init__(*arguments, **options)
            made.append(self)

    monkeypatch.setattr(trace, "Client", Watched)
    outcome = trace.play_scenario_with(Cohort(n), name, target_id=target).outcome
    assert outcome.uploads == {} and not outcome.completed
    assert sorted(client.client_id for client in made) == list(range(1, n + 1))
    for client in made:
        name_of = f"client{client.client_id}"
        received = [m for s, r, m, _ in outcome.transcript if r == name_of]
        sent = [m for s, r, m, _ in outcome.transcript if s == name_of]
        assert MsgType.FINGERPRINT_LIST in received
        assert sent[-1] == MsgType.ABORT and MsgType.MASKED_UPDATE not in sent
        assert client.abort_reason.endswith("received a different round message")


# --- message sizes in real rounds (section 4)


EXPECTED_SIZES = {
    "honest": lambda n: {MsgType.KEY_LIST: 777 * n, MsgType.ROUND_MSG: 203_651 + n,
                         MsgType.FINGERPRINT_LIST: 457 * n, MsgType.KEY_ADVERT: 777},
    "honest-signed": lambda n: {MsgType.KEY_LIST: 777 * n, MsgType.ROUND_MSG: 204_035 + n,
                                MsgType.FINGERPRINT_LIST: 841 * n},
    "recovery": lambda n: {
        MsgType.KEY_ADVERT: 1161, MsgType.KEY_LIST: 1161 * n, MsgType.SHARES: 9 + 796 * (n - 1),
        MsgType.SHARE_LIST: 8 + 796 * (n - 1), MsgType.SURVIVORS: 8 + n,
        MsgType.SURVIVOR_SIG: 393 + n, MsgType.UNMASK_REQUEST: 8 + 385 * n,
        MsgType.UNMASK_SHARES: 9 + 384 * n, MsgType.ROUND_MSG: 203_651 + n},
}


@pytest.mark.parametrize("name, n", [(name, n) for name in EXPECTED_SIZES
                                     for n in SCENARIOS[name].sizes])
def test_the_messages_of_a_round_have_the_sizes_of_section_4(name, n):
    transcript = trace.play_scenario_with(Cohort(n), name).outcome.transcript
    seen = {}
    for _, _, msg_type, length in transcript:
        seen.setdefault(msg_type, set()).add(length)
    for msg_type, length in EXPECTED_SIZES[name](n).items():
        assert seen[msg_type] == {length}, msg_type
    assert ADVERT_BYTES == 777 and ADVERT2_BYTES == 1161
    assert FINGERPRINT_BYTES == 457 and SIGNED_FINGERPRINT_BYTES == 841
    assert roundmsg_bytes(Cohort(n)) == 203_651 + n
    assert signed_roundmsg_bytes(Cohort(n)) == 204_035 + n


# --- the attack with the number of steps alone, for every n and target


class StepServer(Server):
    """Same weights and learning rate for everyone, but only the target does further steps."""

    def __init__(self, target_id, steps, **options):
        weights = (np.zeros((32, 784)), np.ones(32), np.zeros((10, 32)), np.zeros(10))
        super().__init__(weights, RATE, local_steps=1, **options)
        self.target_id, self.target_steps = target_id, steps

    def round_message_for(self, client_id):
        message = self._honest_message(self.round_no)
        if client_id == self.target_id:
            message = replace(message, local_steps=self.target_steps)
        return encode(message, self.cohort)


STEP_CASES = [(n, target) for n in ALL_SIZES for target in range(1, n + 1)]


@pytest.mark.parametrize("n, target", STEP_CASES)
def test_the_step_number_attack_with_no_defence_and_with_each_defence_alone(
    make_clients, n, target
):
    """Section 11, step-number attack: no defence rebuilds the image, A hides it, B stops it."""
    cohort = Cohort(n)
    clients = make_clients(n, False, False)
    outcome = run_round(StepServer(target, 3, expect_fingerprints=False, cohort=cohort),
                        clients, 1)
    assert outcome.completed
    assert np.array_equal(outcome.raw_sum[W1_AND_B1], clients[target].encoded_update[W1_AND_B1])
    rebuilt = reconstruct_input(recover_target_update(outcome.raw_sum), RATE)
    assert np.allclose(rebuilt, default_sample(target)[0], rtol=0, atol=1e-4)

    clients = make_clients(n, True, False)
    outcome = run_round(StepServer(target, 3, expect_fingerprints=False, cohort=cohort),
                        clients, 1)
    assert outcome.completed
    true = add_mod([c.encoded_update for c in clients.values()])
    assert not np.array_equal(outcome.raw_sum, true)
    assert not np.array_equal(outcome.raw_sum[W1_AND_B1],
                              clients[target].encoded_update[W1_AND_B1])

    clients = make_clients(n, False, True)
    outcome = run_round(StepServer(target, 3, expect_defence_a=False, cohort=cohort), clients, 1)
    assert outcome.uploads == {} and not outcome.completed
    assert outcome.aborted_clients == set(cohort.ids)


@pytest.mark.parametrize("n", ALL_SIZES)
def test_the_step_number_attack_leaves_evidence_for_every_number(
    make_clients, outsider_key, roster_of, n
):
    clients = make_clients(n, server_key=outsider_key.public_key())
    server = StepServer(n, 2, signing_key=outsider_key, cohort=Cohort(n))
    outcome = run_round(server, clients, 1)
    assert outcome.uploads == {}
    for client in clients.values():
        assert verify_evidence(client.evidence, outsider_key.public_key(), roster_of(n))


# --- training (sections 8 and 9)


@pytest.mark.parametrize("n, recovery", [(n, False) for n in ALL_SIZES]
                         + [(n, True) for n in RECOVERY_SIZES])
def test_every_client_divides_the_sum_by_the_number_in_it(make_clients, n, recovery):
    """A client averages over the n updates, or over the survivors it signed for."""
    cohort = Cohort(n)
    clients = make_clients(n, recovery=recovery)
    lost = (n,) if recovery else ()
    server = Server(init_weights(0), RATE, cohort=cohort, recovery=recovery)
    outcome = run_round(server, clients, 1, dropouts=dict.fromkeys(lost, MsgType.MASKED_UPDATE))
    assert outcome.completed
    counted = tuple(i for i in cohort.ids if i not in lost)
    for client_id in counted:
        client = clients[client_id]
        assert client.survivors == counted
        assert np.array_equal(client.average, client.result / len(counted))


@pytest.mark.parametrize("n", ALL_SIZES)
def test_training_averages_over_n_updates_like_plain_averaging(make_clients, n):
    cohort = Cohort(n)
    clients = make_clients(n)
    samples = {i: default_sample(i) for i in cohort.ids}
    server = Server(init_weights(0), RATE, cohort=cohort)
    secure = train_secure(server, clients, samples, 3)
    plain = train_plain(init_weights(0), RATE, samples, 3)
    assert secure.completed_rounds == 3
    assert max_difference(secure.weights, plain.weights) < 1e-6
    # The protected models, step by step, for the comparison with plain rounds.
    server = Server(init_weights(0), RATE, cohort=cohort)
    clients = make_clients(n)
    models = [server.weights]
    for round_no in range(3):
        assert run_round(server, clients, round_no).completed
        server.apply_result()
        models.append(server.weights)
    assert check_rounds(models, RATE, samples).ok
    assert secure.losses[-1] < secure.losses[0]


# --- recovery for every n and every set of missing clients (section 12b)


def recovery_cases(n):
    cohort = Cohort(n)
    most = n - cohort.threshold + 1  # up to n - t, and one more
    for size in range(1, most + 1):
        yield from itertools.combinations(cohort.ids, size)


@pytest.mark.parametrize("when", ["before", "after"])
@pytest.mark.parametrize("n", RECOVERY_SIZES)
def test_recovery_for_every_set_of_missing_clients(make_clients, n, when):
    """Up to n - t clients may be missing, before or after their uploads; one more is too many."""
    cohort = Cohort(n)
    msg_type = MsgType.MASKED_UPDATE if when == "before" else MsgType.SURVIVOR_SIG
    checked = 0
    for lost in recovery_cases(n):
        clients = make_clients(n, recovery=True)
        server = Server(init_weights(1), RATE, recovery=True, cohort=cohort)
        outcome = run_round(server, clients, 1, dropouts=dict.fromkeys(lost, msg_type))
        enough = n - len(lost) >= cohort.threshold
        assert outcome.completed is enough, lost
        if not enough:
            assert outcome.raw_sum is None
            continue
        expected = tuple(i for i in cohort.ids if when == "after" or i not in lost)
        assert outcome.survivors == expected, lost
        assert np.array_equal(
            outcome.raw_sum, add_mod([clients[i].encoded_update for i in expected])), lost
        checked += 1
    assert checked == sum(1 for lost in recovery_cases(n) if n - len(lost) >= cohort.threshold)
    # The server's own limit is t as well: with t - 1 answers its time limit ends the round.
    for step in (msg_type, MsgType.UNMASK_SHARES):
        server = Server(init_weights(1), RATE, recovery=True, cohort=cohort)
        silent = dict.fromkeys(cohort.ids[cohort.threshold - 1:], step)
        run_round(server, make_clients(n, recovery=True), 1, dropouts=silent,
                  connections_close=False)
        assert server.raw_sum is None and server.abort_reason == "timeout", step


@pytest.mark.parametrize("n", ALL_SIZES)
def test_recovery_with_three_clients_is_refused_by_a_client(make_clients, n):
    if n == 3:
        with pytest.raises(ValueError, match="at least 4"):
            make_clients(3, recovery=True)
    else:
        assert len(make_clients(n, recovery=True)) == n


@pytest.mark.parametrize("n", RECOVERY_SIZES)
def test_a_survivor_list_with_fewer_than_t_clients_is_refused(n):
    cohort = Cohort(n)
    t = cohort.threshold
    for survivors in itertools.combinations(cohort.ids, t - 1):
        flags = rec.pack_flags(survivors, cohort)
        with pytest.raises(Exception, match="too few"):
            rec.check_survivors(bytes(8) + flags, 0, survivors[0], cohort)
    flags = rec.pack_flags(cohort.ids[:t], cohort)
    assert rec.check_survivors(bytes(8) + flags, 0, 1, cohort) == flags


@pytest.mark.parametrize("n", RECOVERY_SIZES)
def test_an_unmask_request_with_fewer_than_t_signatures_is_refused(
    n, all_signing_keys, roster_of
):
    cohort = Cohort(n)
    roster = roster_of(n)
    t, key_hash = cohort.threshold, bytes(range(32))
    flags = rec.pack_flags(cohort.ids, cohort)
    signatures = {j: rec.sign_survivors(0, key_hash, flags, all_signing_keys[j])
                  for j in cohort.ids}
    for count in (t - 1, t):
        chosen = {j: signatures[j] for j in cohort.ids[:count]}
        body = rec.make_unmask_request(0, flags, chosen, cohort)
        check = lambda: rec.check_unmask_request(  # noqa: E731
            body, 0, 1, flags, signatures[1], key_hash, roster)
        if count < t:
            with pytest.raises(Exception, match="too few"):
                check()
        else:
            check()


# --- the numbers of section 12b, by a search


def smallest_crowd_without_signed_lists(n):
    """The smallest sum a server could get if every client could be shown its own list.

    Holder k answers a list L_k that holds k and at least t clients. For each client j it
    releases the seed share if j is in L_k, else the key share. A sum over U needs t seed
    shares of every member of U and t key shares of every other client. The search goes
    through the holders one by one and keeps, for every client, how many holders so far put
    it on their list, counted up to t: n - t < t, so that is enough to tell both conditions.
    """
    cohort = Cohort(n)
    t = cohort.threshold
    lists = {k: [tuple(int(j == k or j in rest) for j in cohort.ids)
                 for size in range(t - 1, n)
                 for rest in itertools.combinations(set(cohort.ids) - {k}, size)]
             for k in cohort.ids}
    states = {(0,) * n}
    for k in cohort.ids:
        states = {tuple(min(c + x, t) for c, x in zip(state, chosen))
                  for state in states for chosen in lists[k]}
    best = n
    for counts in states:
        members = [c >= t for c in counts]  # t seed shares
        outside = [n - c >= t for c in counts]  # t key shares; never both, since 2t > n
        assert not any(m and o for m, o in zip(members, outside))
        if all(m or o for m, o in zip(members, outside)):  # else some mask stays in the sum
            best = min(best, sum(members))
    return best


def test_without_signed_lists_the_crowd_could_be_smaller_than_t():
    """Section 12b: two for five and for seven clients, three for four and for six."""
    assert {n: smallest_crowd_without_signed_lists(n) for n in RECOVERY_SIZES} == {
        4: 3, 5: 2, 6: 3, 7: 2}


@pytest.mark.parametrize("n", ALL_SIZES)
def test_with_signed_lists_two_lists_cannot_both_be_released_and_the_crowd_is_t(n):
    """DS-21: a client signs one list, so two lists with t signatures each need 2t > n."""
    cohort = Cohort(n)
    t = cohort.threshold
    for first in itertools.combinations(cohort.ids, t):
        for second in itertools.combinations(cohort.ids, t):
            if first != second:
                assert set(first) & set(second)  # some client would have to sign both
    sizes = [len(u) for size in range(1, n + 1) for u in itertools.combinations(cohort.ids, size)
             if len(u) >= t]
    assert min(sizes) == t
