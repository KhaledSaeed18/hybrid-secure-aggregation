"""The number of clients as a value (design specification, sections 2, 4 and 12b; DS-28, DS-29).

These tests need no round: they check the limits, the sizes, the bound of the encoding, and
that every function which takes an identifier or a number keeps to the cohort it is given.
"""
import importlib
import inspect
import pkgutil
from dataclasses import replace

import numpy as np
import pytest

import secagg
from secagg import fingerprints, kex, masks, recovery, roundmsg, shamir
from secagg.attack import build_server
from secagg.cohort import Cohort
from secagg.encoding import add_mod, decode_sum, encode_update
from secagg.errors import KeyFileError, ProtocolError
from secagg.wire import MsgType
from secagg.evidence import EVIDENCE_BYTES, SIGNED_FINGERPRINT_BYTES, signed_roundmsg_bytes
from secagg.fingerprints import FINGERPRINT_BYTES
from secagg.kex import ADVERT_BYTES
from secagg.model import init_weights
from secagg.params import CLIP, D, DEFAULT_CLIENTS, MAX_CLIENTS, MIN_CLIENTS
from secagg.recovery import ADVERT2_BYTES
from secagg.server import Server

SIZES = range(MIN_CLIENTS, MAX_CLIENTS + 1)
ROUND = 0x0102030405060708


# --- the value itself


@pytest.mark.parametrize("n", SIZES)
def test_a_cohort_holds_the_ids_1_to_n(n):
    cohort = Cohort(n)
    assert cohort.n == n and cohort.ids == tuple(range(1, n + 1))
    assert Cohort.of(reversed(cohort.ids)) == cohort


@pytest.mark.parametrize("bad", [2, 8, 0, -5, True, False, 5.0, "5", None])
def test_a_cohort_refuses_every_other_number_and_type(bad):
    """DS-28: from 3 to 7, a whole number; True is not one client."""
    with pytest.raises(ValueError):
        Cohort(bad)


@pytest.mark.parametrize("ids", [(1, 2), (1, 2, 4), (2, 3, 4), (0, 1, 2), tuple(range(1, 9))])
def test_a_cohort_of_ids_must_be_1_to_n(ids):
    with pytest.raises(ValueError):
        Cohort.of(ids)


def test_the_thresholds_are_those_of_the_table():
    """Section 2 and DS-29: t = max(3, n // 2 + 1)."""
    assert [Cohort(n).threshold for n in SIZES] == [3, 3, 3, 4, 4]
    assert [Cohort(n).allows_recovery for n in SIZES] == [False, True, True, True, True]
    assert [Cohort(n).n - Cohort(n).threshold for n in SIZES] == [0, 1, 2, 2, 3]


@pytest.mark.parametrize("n", SIZES)
def test_two_survivor_lists_cannot_both_have_a_majority(n):
    """DS-21 and DS-29 for every n: 2t > n, and no sum may cover fewer than three updates."""
    t = Cohort(n).threshold
    assert 2 * t > n and t >= MIN_CLIENTS


def test_recovery_is_refused_with_three_clients():
    """DS-29: all three would have to answer, so nobody could be missing."""
    with pytest.raises(ValueError, match="at least 4"):
        Cohort(3).check_recovery()
    for n in range(4, MAX_CLIENTS + 1):
        Cohort(n).check_recovery()


@pytest.mark.parametrize("n", SIZES)
def test_check_id_accepts_exactly_the_ids_of_the_cohort(n):
    cohort = Cohort(n)
    for client_id in cohort.ids:
        cohort.check_id(client_id)
    for client_id in (0, n + 1, 8, -1, True, 1.0, "1", None):
        with pytest.raises(ValueError):
            cohort.check_id(client_id)


def test_the_default_number_is_five():
    assert DEFAULT_CLIENTS == 5
    assert Server(init_weights(0), 0.1).cohort == Cohort(5)


# --- sizes (section 4)


@pytest.mark.parametrize("n", SIZES)
def test_the_message_sizes_are_those_of_section_4(n):
    cohort = Cohort(n)
    assert n * ADVERT_BYTES == 777 * n and n * ADVERT2_BYTES == 1161 * n
    assert roundmsg.header_bytes(cohort) == 51 + n
    assert roundmsg.roundmsg_bytes(cohort) == 203_651 + n
    assert signed_roundmsg_bytes(cohort) == 203_651 + n + 384
    assert n * FINGERPRINT_BYTES == 457 * n and n * SIGNED_FINGERPRINT_BYTES == 841 * n
    assert recovery.shares_bytes(cohort) == 9 + 796 * (n - 1)
    assert recovery.share_list_bytes(cohort) == 8 + 796 * (n - 1)
    assert recovery.survivors_bytes(cohort) == 8 + n
    assert recovery.survivor_sig_bytes(cohort) == 393 + n
    assert recovery.unmask_request_bytes(cohort) == 8 + 385 * n
    assert recovery.unmask_shares_bytes(cohort) == 9 + 384 * n
    assert EVIDENCE_BYTES == 1654  # the same for every n


def test_five_clients_keep_the_sizes_of_before():
    five = Cohort(5)
    assert roundmsg.header_bytes(five) == 56 and roundmsg.roundmsg_bytes(five) == 203_656
    assert signed_roundmsg_bytes(five) == 204_040


# --- the bound of the encoding (section 8)


@pytest.mark.parametrize("n", SIZES)
@pytest.mark.parametrize("sign", [1, -1])
def test_n_clients_at_the_clip_value_decode_exactly(n, sign):
    """Section 8: n * 2^28 < 2^31 for every allowed n."""
    update = np.full(D, sign * CLIP)
    total = decode_sum(add_mod([encode_update(update)] * n))
    assert np.array_equal(total, np.full(D, sign * n * CLIP))


def test_eight_clients_at_plus_c_would_decode_wrongly():
    """Why at most 7: eight could reach exactly 2^31, which decodes as -2^31."""
    total = decode_sum(add_mod([encode_update(np.full(D, CLIP))] * 8))
    assert np.all(total == -8 * CLIP)


# --- no hidden default


def _functions_with_a_cohort():
    """Every function and method in the package with a parameter named cohort."""
    for info in pkgutil.iter_modules(secagg.__path__):
        module = importlib.import_module(f"secagg.{info.name}")
        for name, value in list(vars(module).items()):
            if getattr(value, "__module__", None) != module.__name__:
                continue
            members = [(name, value)]
            if inspect.isclass(value):
                members = [(f"{name}.{member}", function)
                           for member, function in vars(value).items()
                           if inspect.isfunction(function)]
            for qualified, function in members:
                if not callable(function):
                    continue
                try:
                    parameters = inspect.signature(function).parameters
                except (TypeError, ValueError):
                    continue
                if "cohort" in parameters:
                    yield f"{info.name}.{qualified}", parameters["cohort"]


def test_no_protocol_function_has_a_default_for_the_cohort():
    """DS-28: the number is passed on. Only the server's setting and the views have five."""
    found = dict(_functions_with_a_cohort())
    assert len(found) > 30  # the search works
    defaults = {name for name, parameter in found.items()
                if parameter.default is not inspect.Parameter.empty}
    assert defaults == {"server.Server.__init__", "trace.group_steps"}


# --- the number is named in what is hashed and signed (section 2)


COUNT_AT = 12 + 8  # after the magic and the round number


def _message():
    return roundmsg.RoundMessage(ROUND, 0.1, *init_weights(3), local_steps=1)


@pytest.mark.parametrize("n", SIZES)
def test_a_round_message_names_the_number_and_its_ids(n):
    data = roundmsg.encode(_message(), Cohort(n))
    assert data[COUNT_AT] == n
    assert data[COUNT_AT + 1 : COUNT_AT + 1 + n] == bytes(range(1, n + 1))
    assert roundmsg.parse(data, ROUND, Cohort(n)).learning_rate == 0.1


@pytest.mark.parametrize("n", SIZES)
def test_parse_refuses_a_message_for_another_number(n):
    """DS-28: the length comes first, then the count and the ids."""
    data = roundmsg.encode(_message(), Cohort(n))
    for other in set(SIZES) - {n}:
        with pytest.raises(ProtocolError, match="length"):
            roundmsg.parse(data, ROUND, Cohort(other))


@pytest.mark.parametrize("n", SIZES)
def test_parse_refuses_a_message_of_the_right_length_that_names_another_number(n):
    data = bytearray(roundmsg.encode(_message(), Cohort(n)))
    for change in ({COUNT_AT: n - 1}, {COUNT_AT: n + 1}, {COUNT_AT + n: n + 1},
                   {COUNT_AT + 1: 2, COUNT_AT + 2: 1}):
        changed = bytearray(data)
        for position, value in change.items():
            changed[position] = value
        with pytest.raises(ProtocolError, match="participant list"):
            roundmsg.parse(bytes(changed), ROUND, Cohort(n))


def test_the_fingerprint_h_differs_for_different_numbers():
    """The same model gives a different h for every n, because the message names n."""
    hashes = {roundmsg.fingerprint(roundmsg.encode(_message(), Cohort(n))) for n in SIZES}
    assert len(hashes) == len(SIZES)


def test_the_key_list_hash_t_differs_for_different_numbers():
    """The input of T has one entry of fixed length for each client."""
    pubs = {i: bytes([i]) * 384 for i in range(1, MAX_CLIENTS + 1)}
    hashes = set()
    for n in SIZES:
        cohort = Cohort(n)
        own = {i: pubs[i] for i in cohort.ids}
        hashes.add(kex.key_list_hash(ROUND, own, cohort))
        hashes.add(recovery.key_list_hash2(ROUND, own, own, cohort))
        fewer = {i: pubs[i] for i in range(1, n)}  # the values of another number
        with pytest.raises(ValueError):
            kex.key_list_hash(ROUND, fewer, cohort)
        with pytest.raises(ValueError):
            recovery.key_list_hash2(ROUND, fewer, fewer, cohort)
    assert len(hashes) == 2 * len(SIZES)


def test_the_signed_survivor_list_differs_for_different_numbers():
    """The flags have one byte per client, so a list of all four is not one of five."""
    t = bytes(32)
    four = recovery.pack_flags((1, 2, 3, 4), Cohort(4))
    five = recovery.pack_flags((1, 2, 3, 4), Cohort(5))
    assert four != five
    assert recovery.survivor_signed_bytes(ROUND, t, four) != recovery.survivor_signed_bytes(
        ROUND, t, five)
    assert recovery.survivors_of(four) == recovery.survivors_of(five) == (1, 2, 3, 4)


# --- an id outside the cohort is refused everywhere


@pytest.fixture(scope="module")
def four(roster_of):
    return roster_of(4)


def test_a_roster_names_its_cohort_and_rosters_of_different_size_differ(roster_of):
    rosters = [roster_of(n) for n in SIZES]
    assert [roster.cohort for roster in rosters] == [Cohort(n) for n in SIZES]
    for first in rosters:
        for second in rosters:
            assert (first == second) is (first is second)


def test_a_client_outside_its_roster_is_refused(four, all_signing_keys):
    from secagg.client import Client
    from secagg.data import default_sample

    with pytest.raises(ValueError):
        Client(5, all_signing_keys[5], four, default_sample(5))


def test_the_checks_of_the_lists_refuse_an_id_outside_the_roster(four, all_signing_keys):
    advert = kex.make_advert(ROUND, 4, kex.new_dh_key(), all_signing_keys[4])
    with pytest.raises(ValueError):
        kex.check_key_list(advert * 4, ROUND, 5, advert, four)
    with pytest.raises(ValueError):
        fingerprints.check_fingerprint_list(
            bytes(4 * FINGERPRINT_BYTES), ROUND, 5, bytes(FINGERPRINT_BYTES), bytes(32),
            bytes(32), four)
    with pytest.raises(ValueError):
        recovery.check_key_list2(bytes(4 * ADVERT2_BYTES), ROUND, 5, bytes(ADVERT2_BYTES), four)


def test_the_mask_and_share_functions_refuse_an_id_outside_the_cohort():
    cohort = Cohort(4)
    with pytest.raises(ValueError):
        masks.apply_masks(np.zeros(D, np.uint32), 5, {}, cohort)
    shares = shamir.split(12345, cohort)
    assert set(shares) == {1, 2, 3, 4}
    with pytest.raises(ValueError):
        shamir.combine({5: shares[1], 2: shares[2], 3: shares[3]}, cohort)
    with pytest.raises(ValueError):
        recovery.pack_flags((1, 2, 5), cohort)


def test_a_server_refuses_a_target_outside_its_cohort():
    for attack in ("suppression", "learning_rate", "difference"):
        with pytest.raises(ValueError):
            build_server(init_weights(0), 0.1, attack=attack, target_id=5, cohort=Cohort(4),
                         recovery=attack == "difference")
        build_server(init_weights(0), 0.1, attack=attack, target_id=4, cohort=Cohort(4),
                     recovery=attack == "difference")


def test_a_server_with_recovery_refuses_three_clients():
    with pytest.raises(ValueError, match="at least 4"):
        Server(init_weights(0), 0.1, recovery=True, cohort=Cohort(3))
    with pytest.raises(ValueError, match="must be a Cohort"):
        Server(init_weights(0), 0.1, cohort=5)


def test_load_identity_refuses_an_id_outside_the_roster(four, tmp_path):
    from secagg import enrol

    with pytest.raises(KeyFileError, match="not in the roster of 4"):
        enrol.load_identity(tmp_path, 5, "unused password", roster=four)


def test_a_round_message_for_four_is_refused_by_a_client_of_five():
    """The same weights, but the message names four clients: refused for its length."""
    data = roundmsg.encode(replace(_message(), local_steps=2), Cohort(4))
    with pytest.raises(ProtocolError):
        roundmsg.parse(data, ROUND, Cohort(5))


# --- an id of another type is never taken for an int (review of the code)


@pytest.mark.parametrize("ids", [[1.0, 2.0, 3.0], [True, 2, 3], [1, 2, "3"]])
def test_cohort_of_refuses_ids_that_are_not_ints(ids):
    with pytest.raises(ValueError):
        Cohort.of(ids)


@pytest.mark.parametrize("client_id", [True, 1.0])
def test_the_server_ignores_an_id_that_is_not_an_int(client_id):
    server = Server(init_weights(0), 0.1, cohort=Cohort(5))
    server.start_round(0)
    assert server.handle(client_id, MsgType.KEY_ADVERT, bytes(777)) == {}
    assert server.client_gone(client_id) == {}
    assert server.active == set(range(1, 6))


@pytest.mark.parametrize("client_id", [True, 1.0])
def test_combine_refuses_a_share_under_an_id_that_is_not_an_int(client_id):
    cohort = Cohort(5)
    shares = shamir.split(12345, cohort)
    chosen = {client_id: shares[1], 2: shares[2], 3: shares[3]}
    with pytest.raises(ValueError):
        shamir.combine(chosen, cohort)
