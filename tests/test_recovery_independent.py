"""Dropout recovery (design section 12b), tested from the design alone.

Everything a test compares with is computed here from the byte layouts of the design, with the
primitives of the cryptography library and Python integers: interpolation, key derivation, masks,
sealing, signatures and message bodies. The code under test is used only as the thing tested.

`Scene` plays the server against real `Client` objects. The clients that are not real are
`Puppet`s: their exponents, seeds and polynomials are known, so a released share can be compared
byte for byte with the share the design asks for.
"""
import hashlib
import secrets
from itertools import combinations, product

import numpy as np
import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from secagg import recovery, shamir
from secagg.attack import DifferencingServer, difference_of_sums
from secagg.client import Client, ClientState
from secagg.data import default_sample
from secagg.errors import ProtocolError
from secagg.group15 import P
from secagg.local import run_round
from secagg.model import init_weights
from secagg.server import Server
from secagg.wire import MsgType
from secagg.cohort import Cohort

FIVE = Cohort(5)  # the default number of clients

Q = (P - 1) // 2
D = 25_450
IDS = (1, 2, 3, 4, 5)
ROUND = 7
RATE = 0.1
NO_SIG = bytes(384)
SHARE_TYPES = {MsgType.UNMASK_SHARES}


# ---------------------------------------------------------------- the design, written again


def u8(number):
    return number.to_bytes(1, "big")


def u64(number):
    return number.to_bytes(8, "big")


def u3072(number):
    return number.to_bytes(384, "big")


def num(data):
    return int.from_bytes(data, "big")


def hkdf(secret, info):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(secret)


def keystream(key):
    """AES-256-CTR from counter block zero, as D big-endian 32-bit integers (section 7)."""
    encryptor = Cipher(algorithms.AES(key), modes.CTR(bytes(16))).encryptor()
    return np.frombuffer(encryptor.update(bytes(4 * D)), dtype=">u4").astype(np.uint32)


def pair_mask(secret, r, i, j, h):
    lo, hi = min(i, j), max(i, j)
    tail = u8(0) if h is None else u8(1) + h
    return keystream(hkdf(secret, b"secagg/mask/v1" + u64(r) + u8(lo) + u8(hi) + tail))


def own_mask(seed, r, i):
    return keystream(hkdf(seed, b"secagg/self/v1" + u64(r) + u8(i)))


def pss():
    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)


def sign(key, message):
    return key.sign(message, pss(), hashes.SHA256())


def verifies(public_key, signature, message):
    try:
        public_key.verify(signature, message, pss(), hashes.SHA256())
    except InvalidSignature:
        return False
    return True


def interpolate(points, at=0):
    """The value at `at` of the polynomial through `points` (id -> integer), modulo Q."""
    total = 0
    for i, y in points.items():
        top = bottom = 1
        for j in points:
            if j != i:
                top = top * (at - j) % Q
                bottom = bottom * (i - j) % Q
        total += y * top * pow(bottom, -1, Q)
    return total % Q


def share_info(r, sender, receiver):
    return b"secagg/share/v1" + u64(r) + u8(sender) + u8(receiver)


def alive_bytes(r, t, flags):
    return b"secagg/alive/v1" + u64(r) + t + flags


def round_message(r, weights, rate=RATE):
    """The fixed layout of section 5."""
    header = b"SECAGG-RM-v1" + u64(r) + bytes([5, 1, 2, 3, 4, 5])
    header += b"".join(n.to_bytes(4, "big") for n in (784, 32, 10)) + bytes([1, 1])
    header += np.array(rate, dtype=">f8").tobytes()
    header += (1).to_bytes(4, "big") * 2
    body = header + b"".join(np.asarray(w).astype(">f8").tobytes() for w in weights)
    assert len(body) == 203_656
    return body


def total(vectors):
    """The sum modulo 2^32."""
    acc = np.zeros(D, dtype=np.uint64)
    for vector in vectors:
        acc += np.asarray(vector).astype(np.uint64)
    return (acc % 2**32).astype(np.uint32)


def minus(left, right):
    return ((left.astype(np.int64) - right.astype(np.int64)) % 2**32).astype(np.uint32)


def flags_of(*survivors):
    return bytes(1 if i in survivors else 0 for i in IDS)


class Puppet:
    """A client played by the test: every secret is known."""

    def __init__(self, client_id):
        self.id = client_id
        self.x = secrets.randbits(300) + 2
        self.c = secrets.randbits(300) + 2
        self.pub = u3072(pow(2, self.x, P))
        self.cpub = u3072(pow(2, self.c, P))
        self.seed = secrets.token_bytes(32)
        self.x_shares = self._split(self.x)
        self.b_shares = self._split(num(self.seed))

    @staticmethod
    def _split(secret):
        a1, a2 = secrets.randbelow(Q), secrets.randbelow(Q)
        return {j: u3072((secret + a1 * j + a2 * j * j) % Q) for j in IDS}

    def pair_for(self, receiver):
        return self.x_shares[receiver] + self.b_shares[receiver]


def seal(secret, r, sender, receiver, t, pair):
    info = share_info(r, sender, receiver)
    nonce = secrets.token_bytes(12)
    return nonce + AESGCM(hkdf(secret, info)).encrypt(nonce, pair, info + t)


class Scene:
    """A server played by the test. `real` are Client objects, the other ids are puppets."""

    def __init__(self, signing_keys, roster, real, *, defence_a=True, defence_b=True, r=ROUND):
        self.keys, self.r = signing_keys, r
        self.defence_a, self.defence_b = defence_a, defence_b
        self.clients = {
            i: Client(
                i, signing_keys[i], roster, default_sample(i),
                defence_a=defence_a, defence_b=defence_b, recovery=True,
            )
            for i in real
        }
        self.puppets = {i: Puppet(i) for i in IDS if i not in real}
        self.message = round_message(r, init_weights(3))
        self.h = hashlib.sha256(self.message).digest()
        self.uploads = {}

    def ask(self, i, msg_type, body, expected, length):
        """Send one message to a real client and return the body of its only answer."""
        reply = self.clients[i].handle(msg_type, body)
        assert [kind for kind, _ in reply] == [expected], self.clients[i].abort_reason
        assert len(reply[0][1]) == length
        return reply[0][1]

    def exchange_keys(self):
        adverts = {}
        for i in self.clients:
            adverts[i] = self.ask(i, MsgType.ROUND_START, u64(self.r), MsgType.KEY_ADVERT, 1161)
        for i, puppet in self.puppets.items():
            head = u64(self.r) + u8(i) + puppet.pub + puppet.cpub
            adverts[i] = head + sign(self.keys[i], b"secagg/kex2/v1" + head)
        self.adverts = adverts
        self.pubs = {i: adverts[i][9:393] for i in IDS}
        self.cpubs = {i: adverts[i][393:777] for i in IDS}
        self.t = hashlib.sha256(
            b"secagg/keys2/v1" + u64(self.r)
            + b"".join(u8(i) + self.pubs[i] + self.cpubs[i] for i in IDS)
        ).digest()
        return self

    def collect_shares(self):
        """KEY_LIST to everybody; afterwards entries[(i, j)] is the entry from i to j."""
        key_list = b"".join(self.adverts[i] for i in IDS)
        self.entries, self.shares_bodies = {}, {}
        for i in self.clients:
            body = self.ask(i, MsgType.KEY_LIST, key_list, MsgType.SHARES, 3193)
            self.shares_bodies[i] = body
            for k, j in enumerate(j for j in IDS if j != i):
                self.entries[i, j] = body[9 + 796 * k : 9 + 796 * (k + 1)]
        for i, puppet in self.puppets.items():
            for j in IDS:
                if j != i:
                    self.entries[i, j] = self.puppet_entry(i, j, puppet.pair_for(j))
        return self

    def puppet_entry(self, i, j, pair, **changed):
        """An entry from puppet i to j; `changed` replaces what the sealing uses."""
        exponent = changed.get("exponent", self.puppets[i].c)
        peer = num(changed.get("peer", self.cpubs[j]))
        return seal(
            u3072(pow(peer, exponent, P)),
            changed.get("r", self.r), changed.get("sender", i), changed.get("receiver", j),
            changed.get("t", self.t), pair,
        )

    def open_as_puppet(self, sender, receiver):
        """What a puppet reads in an entry that a real client sent to it."""
        entry = self.entries[sender, receiver]
        info = share_info(self.r, sender, receiver)
        secret = u3072(pow(num(self.cpubs[sender]), self.puppets[receiver].c, P))
        pair = AESGCM(hkdf(secret, info)).decrypt(entry[:12], entry[12:], info + self.t)
        return pair[:384], pair[384:]

    def share_list(self, j, **replaced):
        """The SHARE_LIST of client j; `from_<i>=entry` replaces one entry."""
        return u64(self.r) + b"".join(
            replaced.get(f"from_{i}", self.entries[i, j]) for i in IDS if i != j
        )

    def deliver_shares(self):
        for i, client in self.clients.items():
            assert client.handle(MsgType.SHARE_LIST, self.share_list(i)) == []
            assert client.state is ClientState.WAIT_ROUND_MSG, client.abort_reason
        return self

    def collect_uploads(self):
        length = 9 + 4 * D
        if self.defence_b:
            entries = {}
            for i in self.clients:
                entries[i] = self.ask(i, MsgType.ROUND_MSG, self.message, MsgType.FINGERPRINT, 457)
            for i in self.puppets:
                head = u64(self.r) + u8(i) + self.h + self.t
                entries[i] = head + sign(self.keys[i], b"secagg/fp/v1" + head)
            listed = b"".join(entries[i] for i in IDS)
            step = MsgType.FINGERPRINT_LIST, listed
        else:
            step = MsgType.ROUND_MSG, self.message
        for i, client in self.clients.items():
            body = self.ask(i, *step, MsgType.MASKED_UPDATE, length)
            assert body[:9] == u64(self.r) + u8(i)
            self.uploads[i] = np.frombuffer(body[9:], dtype=">u4").astype(np.uint32)
            assert client.state is ClientState.WAIT_SURVIVORS
        return self

    def until_uploads(self):
        return self.exchange_keys().collect_shares().deliver_shares().collect_uploads()

    def signature(self, i, flags, *, r=None, t=None):
        """A genuine signature of client i on a survivor list."""
        r, t = self.r if r is None else r, self.t if t is None else t
        return sign(self.keys[i], alive_bytes(r, t, flags))

    def show_list(self, i, flags):
        """SURVIVORS to a real client; returns the signature it sends."""
        body = self.ask(i, MsgType.SURVIVORS, u64(self.r) + flags, MsgType.SURVIVOR_SIG, 398)
        assert body[:14] == u64(self.r) + u8(i) + flags
        assert verifies(self.keys[i].public_key(), body[14:], alive_bytes(self.r, self.t, flags))
        return body[14:]

    def request(self, flags, slots, *, r=None):
        r = self.r if r is None else r
        return u64(r) + flags + b"".join(slots.get(i, NO_SIG) for i in IDS)

    def release(self, i, request):
        """A valid request to a real client; returns the five released shares by id."""
        body = self.ask(i, MsgType.UNMASK_REQUEST, request, MsgType.UNMASK_SHARES, 1929)
        assert body[:9] == u64(self.r) + u8(i)
        return {j: body[9 + 384 * (j - 1) : 9 + 384 * j] for j in IDS}

    def finish(self, survivors):
        """All survivors (real clients) sign one list and release. Returns id -> shares."""
        flags = flags_of(*survivors)
        slots = {i: self.show_list(i, flags) for i in survivors}
        return {i: self.release(i, self.request(flags, slots)) for i in survivors}

    def assert_aborted(self, i, reply):
        """The client answered with ABORT only, and nothing makes it sign or release later."""
        client = self.clients[i]
        assert reply == [(MsgType.ABORT, u64(self.r) + u8(i))]
        assert client.state is ClientState.IDLE
        assert client.abort_reason
        assert client.survivors is None
        everyone = flags_of(*IDS)
        slots = {j: self.signature(j, everyone) for j in IDS}
        for msg_type, body in [
            (MsgType.SHARE_LIST, self.share_list(i)),
            (MsgType.ROUND_MSG, self.message),
            (MsgType.SURVIVORS, u64(self.r) + everyone),
            (MsgType.UNMASK_REQUEST, self.request(everyone, slots)),
            (MsgType.RESULT, u64(self.r) + bytes(4 * D)),
        ]:
            assert client.handle(msg_type, body) == []
        assert client.completed_rounds == 0


def rebuild(released, j, holders):
    """The secret of client j from the releases of `holders`."""
    return interpolate({i: num(released[i][j]) for i in holders})


@pytest.fixture
def scene_for(signing_keys, roster):
    def build(*real, **options):
        return Scene(signing_keys, roster, real, **options)

    return build


# ---------------------------------------------------------------- 1. secret sharing


def test_the_generator_has_order_q():
    """Section 12b, shares: 2^q mod p = 1, so reducing an exponent modulo q loses nothing."""
    assert pow(2, Q, P) == 1
    x = Q + secrets.randbelow(Q)
    assert pow(2, x % Q, P) == pow(2, x, P)


@pytest.mark.parametrize(
    "secret", [0, 1, Q - 1, secrets.randbelow(Q), secrets.randbelow(2**256)],
    ids=["zero", "one", "q-1", "random", "random-seed"],
)
def test_every_three_shares_rebuild_the_secret(secret):
    """Threshold 3 of 5, with an interpolation that is not the one under test as well."""
    shares = shamir.split(secret, FIVE)
    assert set(shares) == set(IDS)
    assert all(len(share) == 384 and num(share) < Q for share in shares.values())
    for size in (3, 4, 5):
        for chosen in combinations(IDS, size):
            subset = {i: shares[i] for i in chosen}
            assert shamir.combine(subset, FIVE) == secret
            assert interpolate({i: num(s) for i, s in subset.items()}) == secret


def test_the_polynomial_is_new_for_every_split():
    first, second = shamir.split(5, FIVE), shamir.split(5, FIVE)
    assert all(first[i] != second[i] for i in IDS)


@pytest.mark.parametrize("held", list(combinations(IDS, 2)))
def test_two_shares_fit_every_secret(held):
    """For two fixed shares and any secret there is a polynomial of degree 2 through them."""
    real = shamir.split(secrets.randbelow(Q), FIVE)
    known = {i: num(real[i]) for i in held}
    for candidate in (0, 1, Q - 1, secrets.randbelow(Q)):
        points = {0: candidate, **known}
        shares = {i: u3072(interpolate(points, at=i)) for i in IDS}
        assert all(shares[i] == real[i] for i in held)
        for third in set(IDS) - set(held):
            assert shamir.combine({i: shares[i] for i in (*held, third)}, FIVE) == candidate
        assert shamir.combine(shares, FIVE) == candidate


@pytest.mark.parametrize("chosen", [c for n in (4, 5) for c in combinations(IDS, n)])
def test_a_further_share_off_the_polynomial_is_rejected(chosen):
    """DS-22: whichever share is wrong, and also when it is wrong by one."""
    shares = shamir.split(secrets.randbelow(Q), FIVE)
    for wrong in chosen:
        for offset in (1, secrets.randbelow(Q - 1) + 1):
            subset = {i: shares[i] for i in chosen}
            subset[wrong] = u3072((num(shares[wrong]) + offset) % Q)
            with pytest.raises(ProtocolError):
                shamir.combine(subset, FIVE)


def test_a_share_at_or_above_q_is_rejected():
    """The share plus q is the same value modulo q, so only the range check can refuse it."""
    shares = shamir.split(secrets.randbelow(Q), FIVE)
    assert shamir.check_share(u3072(Q - 1)) == Q - 1
    for bad in (Q, Q + 1, 2**3072 - 1, num(shares[2]) + Q):
        with pytest.raises(ProtocolError):
            shamir.check_share(u3072(bad))
    for chosen in ((1, 2, 3), (1, 3, 2, 4), IDS):
        subset = {i: shares[i] for i in chosen}
        subset[2] = u3072(num(shares[2]) + Q)
        with pytest.raises(ProtocolError):
            shamir.combine(subset, FIVE)


@pytest.mark.parametrize("length", [0, 383, 385])
def test_a_share_of_the_wrong_length_is_rejected(length):
    with pytest.raises(ProtocolError):
        shamir.check_share(bytes(length))


def test_bad_arguments_of_split_and_combine():
    shares = shamir.split(9, FIVE)
    for secret in (-1, Q, Q + 1):
        with pytest.raises(ValueError):
            shamir.split(secret, FIVE)
    for size in (0, 1, 2):
        with pytest.raises(ValueError):
            shamir.combine({i: shares[i] for i in IDS[:size]}, FIVE)
    for outside in (0, 6, -1):
        with pytest.raises(ValueError):
            shamir.combine({1: shares[1], 2: shares[2], outside: shares[3]}, FIVE)
        with pytest.raises(ValueError):
            shamir.combine({**shares, outside: shares[3]}, FIVE)


# ---------------------------------------------------------------- 2. the share channel


@pytest.fixture
def sealed():
    key, t, pair = secrets.token_bytes(32), secrets.token_bytes(32), secrets.token_bytes(768)
    return key, t, pair, recovery.seal_pair(key, ROUND, 2, 4, t, pair)


def test_an_entry_has_the_layout_of_the_design(sealed):
    """nonce ‖ AES-256-GCM with the round, both ends and T as associated data; both directions."""
    key, t, pair, entry = sealed
    info = share_info(ROUND, 2, 4)
    assert len(entry) == 796
    assert AESGCM(key).decrypt(entry[:12], entry[12:], info + t) == pair
    secret = secrets.token_bytes(384)
    assert recovery.derive_channel_key(secret, ROUND, 2, 4) == hkdf(secret, info)
    mine = seal(secret, ROUND, 2, 4, t, pair)
    assert recovery.open_pair(hkdf(secret, info), ROUND, 2, 4, t, mine) == pair


@pytest.mark.parametrize("changed", ["key", "round", "sender", "receiver", "t"])
def test_an_entry_opens_only_in_its_own_place(sealed, changed):
    """Each value is changed alone, with the key held fixed: the associated data must catch it."""
    key, t, pair, entry = sealed
    right = {"key": key, "round": ROUND, "sender": 2, "receiver": 4, "t": t}
    wrong = {
        "key": bytes([key[0] ^ 1]) + key[1:], "round": ROUND + 1, "sender": 3, "receiver": 5,
        "t": t[:-1] + bytes([t[-1] ^ 1]),
    }
    assert recovery.open_pair(*right.values(), entry) == pair
    with pytest.raises(ProtocolError):
        recovery.open_pair(*{**right, changed: wrong[changed]}.values(), entry)


def test_one_flipped_bit_anywhere_in_an_entry_is_rejected(sealed):
    key, t, _, entry = sealed
    for bit in range(8 * len(entry)):
        damaged = bytearray(entry)
        damaged[bit // 8] ^= 1 << bit % 8
        with pytest.raises(ProtocolError):
            recovery.open_pair(key, ROUND, 2, 4, t, bytes(damaged))


def test_an_entry_of_the_wrong_length_is_rejected(sealed):
    key, t, _, entry = sealed
    for bad in (b"", entry[:12], entry[:-1], entry + b"\0"):
        with pytest.raises(ProtocolError):
            recovery.open_pair(key, ROUND, 2, 4, t, bad)


def test_the_two_directions_and_two_rounds_have_different_keys():
    """DS-19."""
    secret = secrets.token_bytes(384)
    keys = {
        recovery.derive_channel_key(secret, r, i, j)
        for r in (1, 2) for i in IDS for j in IDS if i != j
    }
    assert len(keys) == 40


def test_two_sealings_of_the_same_shares_differ(sealed):
    key, t, pair, entry = sealed
    again = recovery.seal_pair(key, ROUND, 2, 4, t, pair)
    assert again[:12] != entry[:12]
    assert again[12:] != entry[12:]


def test_a_client_shares_its_mask_exponent_and_its_seed(scene_for):
    """Puppets open what a real client sent: the shares rebuild x_i and b_i, and y_i follows."""
    scene = scene_for(2).until_uploads()
    advert = scene.adverts[2]
    public = scene.keys[2].public_key()
    assert advert[:9] == u64(ROUND) + u8(2)
    assert verifies(public, advert[777:], b"secagg/kex2/v1" + advert[:777])
    assert scene.shares_bodies[2][:9] == u64(ROUND) + u8(2)
    assert scene.pubs[2] != scene.cpubs[2]

    held = {j: scene.open_as_puppet(2, j) for j in scene.puppets}
    seeds, exponents = set(), set()
    for three in combinations(held, 3):
        exponents.add(interpolate({j: num(held[j][0]) for j in three}))
        seeds.add(interpolate({j: num(held[j][1]) for j in three}))
    assert len(exponents) == len(seeds) == 1
    assert u3072(pow(2, exponents.pop(), P)) == scene.pubs[2]

    seed = seeds.pop().to_bytes(32, "big")
    expected = [scene.clients[2].encoded_update, own_mask(seed, ROUND, 2)]
    for j, puppet in scene.puppets.items():
        mask = pair_mask(u3072(pow(num(scene.pubs[2]), puppet.x, P)), ROUND, 2, j, scene.h)
        expected.append(mask if j > 2 else minus(np.zeros(D, np.uint32), mask))
    assert np.array_equal(scene.uploads[2], total(expected))


# ---------------------------------------------------------------- 3. whole rounds


def make_parties(signing_keys, roster, *, a=True, b=True, on=True, server_key=None):
    options = {"recovery": True, "expect_defence_a": a} if on else {}
    server = Server(
        init_weights(3), RATE, expect_fingerprints=b, signing_key=server_key, **options
    )
    public = server_key.public_key() if server_key else None
    clients = {
        i: Client(
            i, signing_keys[i], roster, default_sample(i),
            defence_a=a, defence_b=b, server_key=public, recovery=on,
        )
        for i in IDS
    }
    return server, clients


def sent_types(outcome):
    return {kind for sender, _, kind, _ in outcome.transcript if sender != "server"}


def assert_sum_of(outcome, clients, survivors):
    assert outcome.completed is True
    assert outcome.survivors == tuple(survivors)
    expected = total(clients[i].encoded_update for i in survivors)
    assert np.array_equal(outcome.raw_sum, expected)


@pytest.mark.parametrize("a,b", list(product((True, False), repeat=2)))
def test_with_nobody_missing_the_sum_is_exact_and_as_without_recovery(signing_keys, roster, a, b):
    server, clients = make_parties(signing_keys, roster, a=a, b=b)
    outcome = run_round(server, clients, ROUND)
    assert_sum_of(outcome, clients, IDS)

    plain_server, plain_clients = make_parties(signing_keys, roster, a=a, b=b, on=False)
    plain = run_round(plain_server, plain_clients, ROUND)
    assert plain.completed is True
    assert np.array_equal(plain.raw_sum, outcome.raw_sum)
    for i in IDS:
        assert np.array_equal(plain_clients[i].result, clients[i].result)
        assert np.array_equal(plain_clients[i].average, clients[i].average)


@pytest.mark.parametrize("missing", [c for n in (1, 2) for c in combinations(IDS, n)])
def test_one_or_two_missing_give_the_sum_of_the_survivors(signing_keys, roster, missing):
    server, clients = make_parties(signing_keys, roster)
    outcome = run_round(
        server, clients, ROUND, dropouts={i: MsgType.MASKED_UPDATE for i in missing}
    )
    left = [i for i in IDS if i not in missing]
    assert set(outcome.uploads) == set(left)
    assert_sum_of(outcome, clients, left)
    signed = outcome.raw_sum.astype(np.int64)
    signed[signed >= 2**31] -= 2**32
    for i in left:
        assert np.array_equal(clients[i].result, signed / 2**24)
        assert np.array_equal(clients[i].average, signed / 2**24 / len(left))


@pytest.mark.parametrize("a,b", list(product((True, False), repeat=2)))
def test_a_silent_client_without_a_closed_connection(signing_keys, roster, a, b):
    """The server learns of the loss only through its time limit; every defence setting."""
    server, clients = make_parties(signing_keys, roster, a=a, b=b)
    outcome = run_round(
        server, clients, ROUND, connections_close=False,
        dropouts={2: MsgType.MASKED_UPDATE, 5: MsgType.MASKED_UPDATE},
    )
    assert_sum_of(outcome, clients, (1, 3, 4))


@pytest.mark.parametrize("closed", [True, False])
@pytest.mark.parametrize("missing", [(1, 2, 3), (1, 3, 5), (3, 4, 5), (1, 2, 4, 5)])
def test_three_missing_abort_and_nobody_releases_a_share(signing_keys, roster, missing, closed):
    server, clients = make_parties(signing_keys, roster)
    outcome = run_round(
        server, clients, ROUND, connections_close=closed,
        dropouts={i: MsgType.MASKED_UPDATE for i in missing},
    )
    assert outcome.completed is False
    assert outcome.raw_sum is None
    assert outcome.server_aborted is True
    assert not sent_types(outcome) & (SHARE_TYPES | {MsgType.SURVIVOR_SIG})
    assert all(client.state is ClientState.IDLE for client in clients.values())


@pytest.mark.parametrize("closed", [True, False])
@pytest.mark.parametrize("last", [MsgType.SURVIVOR_SIG, MsgType.UNMASK_SHARES])
@pytest.mark.parametrize("missing", [(4,), (1, 5)])
def test_a_client_lost_after_its_upload_stays_in_the_sum(
    signing_keys, roster, missing, last, closed
):
    server, clients = make_parties(signing_keys, roster)
    outcome = run_round(
        server, clients, ROUND, connections_close=closed, dropouts={i: last for i in missing}
    )
    assert_sum_of(outcome, clients, IDS)


def test_losses_before_and_after_the_upload_in_one_round(signing_keys, roster):
    server, clients = make_parties(signing_keys, roster)
    dropouts = {3: MsgType.MASKED_UPDATE, 1: MsgType.UNMASK_SHARES}
    outcome = run_round(server, clients, ROUND, dropouts=dropouts)
    assert_sum_of(outcome, clients, (1, 2, 4, 5))


def test_three_lost_after_the_upload_abort_before_any_release(signing_keys, roster):
    server, clients = make_parties(signing_keys, roster)
    outcome = run_round(
        server, clients, ROUND, dropouts={i: MsgType.SURVIVOR_SIG for i in (1, 2, 5)}
    )
    assert outcome.completed is False
    assert outcome.raw_sum is None
    assert not sent_types(outcome) & SHARE_TYPES


def test_a_client_that_was_missing_can_take_part_in_the_next_round(signing_keys, roster):
    server, clients = make_parties(signing_keys, roster)
    run_round(server, clients, ROUND, dropouts={2: MsgType.MASKED_UPDATE})
    assert_sum_of(run_round(server, clients, ROUND + 1), clients, IDS)


@pytest.mark.parametrize("missing", [(), (2,), (1, 4)])
def test_recovery_with_signed_round_messages(signing_keys, roster, outsider_key, missing):
    """Sections 12a and 12b together."""
    server, clients = make_parties(signing_keys, roster, server_key=outsider_key)
    outcome = run_round(
        server, clients, ROUND, dropouts={i: MsgType.MASKED_UPDATE for i in missing}
    )
    assert_sum_of(outcome, clients, [i for i in IDS if i not in missing])
    lengths = {kind: length for _, _, kind, length in outcome.transcript}
    assert lengths[MsgType.ROUND_MSG] == 203_656 + 384
    assert lengths[MsgType.FINGERPRINT] == 841
    assert all(client.evidence is None for client in clients.values())


# ---------------------------------------------------------------- 4. a server that breaks the rules

ME = 2  # the real client; 1, 3, 4 and 5 are puppets whose signatures the test makes itself
LIST = flags_of(1, 2, 3, 4)


@pytest.fixture
def uploaded(scene_for):
    return scene_for(ME).until_uploads()


@pytest.mark.parametrize("survivors", [IDS, (1, 2, 3, 4), (2, 4, 5)])
def test_control_a_valid_list_and_request_are_accepted(uploaded, survivors):
    """The messages of the negative tests below are accepted when nothing in them is wrong."""
    flags = flags_of(*survivors)
    slots = {ME: uploaded.show_list(ME, flags)}
    others = [i for i in survivors if i != ME][:2]  # exactly three signatures
    slots.update({i: uploaded.signature(i, flags) for i in others})
    uploaded.release(ME, uploaded.request(flags, slots))
    assert uploaded.clients[ME].state is ClientState.WAIT_RESULT
    assert uploaded.clients[ME].survivors == tuple(survivors)


@pytest.mark.parametrize(
    "flags",
    [flags_of(1, 3, 4, 5), flags_of(1, 2), flags_of(2), bytes([1, 1, 1, 1, 2]),
     bytes([1, 2, 1, 1, 1]), bytes([1, 1, 1, 0, 255])],
    ids=["own-flag-0", "two-flags", "one-flag", "a-flag-of-2", "own-flag-of-2", "a-flag-of-255"],
)
def test_a_bad_survivor_list_is_not_signed(uploaded, flags):
    reply = uploaded.clients[ME].handle(MsgType.SURVIVORS, u64(ROUND) + flags)
    uploaded.assert_aborted(ME, reply)


@pytest.mark.parametrize("r", [0, ROUND - 1, ROUND + 1])
def test_a_survivor_list_of_another_round_is_not_signed(uploaded, r):
    reply = uploaded.clients[ME].handle(MsgType.SURVIVORS, u64(r) + LIST)
    uploaded.assert_aborted(ME, reply)


@pytest.mark.parametrize("body", [LIST, u64(ROUND) + LIST[:-1], u64(ROUND) + LIST + b"\1"])
def test_a_survivor_list_of_the_wrong_length_is_not_signed(uploaded, body):
    uploaded.assert_aborted(ME, uploaded.clients[ME].handle(MsgType.SURVIVORS, body))


@pytest.mark.parametrize("second", [LIST, flags_of(2, 3, 4, 5)], ids=["same", "different"])
def test_a_second_survivor_list_aborts(uploaded, second):
    uploaded.show_list(ME, LIST)
    reply = uploaded.clients[ME].handle(MsgType.SURVIVORS, u64(ROUND) + second)
    uploaded.assert_aborted(ME, reply)


def test_a_request_before_any_list_aborts(uploaded):
    """All signatures are genuine, the client's own included."""
    slots = {i: uploaded.signature(i, LIST) for i in (1, 2, 3, 4)}
    reply = uploaded.clients[ME].handle(MsgType.UNMASK_REQUEST, uploaded.request(LIST, slots))
    uploaded.assert_aborted(ME, reply)


def test_a_result_in_the_place_of_the_list_aborts(uploaded):
    reply = uploaded.clients[ME].handle(MsgType.RESULT, u64(ROUND) + bytes(4 * D))
    uploaded.assert_aborted(ME, reply)
    assert uploaded.clients[ME].result is None


def test_a_result_in_the_place_of_the_request_aborts(uploaded):
    uploaded.show_list(ME, LIST)
    reply = uploaded.clients[ME].handle(MsgType.RESULT, u64(ROUND) + bytes(4 * D))
    uploaded.assert_aborted(ME, reply)
    assert uploaded.clients[ME].result is None


@pytest.mark.parametrize("signed_over", ["the signed list", "the list in the request"])
def test_a_request_with_other_flags_aborts(uploaded, signed_over):
    """Either every signature is valid for what the client signed, or for what is asked."""
    own = uploaded.show_list(ME, LIST)
    asked = flags_of(1, 2, 3)
    over = LIST if signed_over == "the signed list" else asked
    slots = {i: uploaded.signature(i, over) for i in (1, 3, 4)}
    slots[ME] = own if over == LIST else uploaded.signature(ME, asked)
    reply = uploaded.clients[ME].handle(MsgType.UNMASK_REQUEST, uploaded.request(asked, slots))
    uploaded.assert_aborted(ME, reply)


@pytest.mark.parametrize("others", [(), (1,), (3,), (4,)])
def test_a_request_with_fewer_than_three_signatures_aborts(uploaded, others):
    slots = {ME: uploaded.show_list(ME, LIST)}
    slots.update({i: uploaded.signature(i, LIST) for i in others})
    reply = uploaded.clients[ME].handle(MsgType.UNMASK_REQUEST, uploaded.request(LIST, slots))
    uploaded.assert_aborted(ME, reply)


def flip_last_bit(data):
    return data[:-1] + bytes([data[-1] ^ 1])


BAD_SLOTS = {
    "genuine-over-another-list": lambda s, _: s.signature(4, flags_of(2, 3, 4, 5)),
    "genuine-over-another-round": lambda s, _: s.signature(4, LIST, r=ROUND - 1),
    "genuine-over-another-key-list": lambda s, _: s.signature(4, LIST, t=bytes(32)),
    "moved-from-another-position": lambda s, _: s.signature(3, LIST),
    "copy-of-the-own-signature": lambda s, own: own,
    "signature-without-the-label": lambda s, _: sign(s.keys[4], u64(ROUND) + s.t + LIST),
    "one-flipped-bit": lambda s, _: flip_last_bit(s.signature(4, LIST)),
    "zeros-but-one-bit": lambda s, _: flip_last_bit(NO_SIG),
    "random": lambda s, _: bytes(1) + secrets.token_bytes(383),
}


@pytest.mark.parametrize("valid", [(3,), (1, 3)], ids=["as-the-third", "beside-three-valid"])
@pytest.mark.parametrize("kind", BAD_SLOTS)
def test_a_slot_that_is_neither_zeros_nor_valid_aborts(uploaded, kind, valid):
    """Slot 4 is bad. Beside three valid signatures only the rule about the slot can refuse it."""
    own = uploaded.show_list(ME, LIST)
    slots = {ME: own, 4: BAD_SLOTS[kind](uploaded, own)}
    slots.update({i: uploaded.signature(i, LIST) for i in valid})
    reply = uploaded.clients[ME].handle(MsgType.UNMASK_REQUEST, uploaded.request(LIST, slots))
    uploaded.assert_aborted(ME, reply)


def test_a_signature_by_an_unknown_key_aborts(uploaded, outsider_key):
    slots = {ME: uploaded.show_list(ME, LIST), 1: uploaded.signature(1, LIST)}
    slots[3] = uploaded.signature(3, LIST)
    slots[4] = sign(outsider_key, alive_bytes(ROUND, uploaded.t, LIST))
    reply = uploaded.clients[ME].handle(MsgType.UNMASK_REQUEST, uploaded.request(LIST, slots))
    uploaded.assert_aborted(ME, reply)


@pytest.mark.parametrize("own_slot", ["another valid signature", "zeros"])
def test_the_own_slot_must_hold_the_signature_that_was_sent(uploaded, own_slot):
    """PSS is randomised: a second signature by the same key is valid but not the one sent."""
    sent = uploaded.show_list(ME, LIST)
    slots = {i: uploaded.signature(i, LIST) for i in (1, 3, 4)}
    if own_slot != "zeros":
        slots[ME] = uploaded.signature(ME, LIST)
        assert slots[ME] != sent
    reply = uploaded.clients[ME].handle(MsgType.UNMASK_REQUEST, uploaded.request(LIST, slots))
    uploaded.assert_aborted(ME, reply)


@pytest.mark.parametrize("fault", ["round", "short", "long"])
def test_a_request_of_another_round_or_length_aborts(uploaded, fault):
    slots = {ME: uploaded.show_list(ME, LIST)}
    slots.update({i: uploaded.signature(i, LIST) for i in (1, 3, 4)})
    body = uploaded.request(LIST, slots, r=ROUND + 1 if fault == "round" else ROUND)
    body = {"round": body, "short": body[:-1], "long": body + b"\0"}[fault]
    uploaded.assert_aborted(ME, uploaded.clients[ME].handle(MsgType.UNMASK_REQUEST, body))


@pytest.mark.parametrize("message", ["request", "list"])
def test_nothing_more_after_a_release(uploaded, message):
    """One request per round: the same valid request again, or a new list, aborts."""
    slots = {ME: uploaded.show_list(ME, LIST)}
    slots.update({i: uploaded.signature(i, LIST) for i in (1, 3, 4)})
    request = uploaded.request(LIST, slots)
    uploaded.release(ME, request)
    if message == "request":
        reply = uploaded.clients[ME].handle(MsgType.UNMASK_REQUEST, request)
    else:
        reply = uploaded.clients[ME].handle(MsgType.SURVIVORS, u64(ROUND) + LIST)
    uploaded.assert_aborted(ME, reply)


@pytest.mark.parametrize("ending", ["abort", "timeout"])
def test_an_abort_or_a_timeout_between_list_and_request_ends_the_release(uploaded, ending):
    slots = {ME: uploaded.show_list(ME, LIST)}
    slots.update({i: uploaded.signature(i, LIST) for i in (1, 3, 4)})
    client = uploaded.clients[ME]
    if ending == "abort":
        assert client.handle(MsgType.ABORT, u64(ROUND) + u8(0)) == []
    else:
        assert client.on_timeout() == [(MsgType.ABORT, u64(ROUND) + u8(ME))]
    assert client.state is ClientState.IDLE
    assert client.handle(MsgType.UNMASK_REQUEST, uploaded.request(LIST, slots)) == []


# --------------------------------------------------------------- 5. what is released (DS-20, DS-21)


@pytest.mark.parametrize("survivors", [IDS, (1, 2, 3, 4), (2, 3, 5), (1, 2, 4)])
def test_the_released_share_is_exactly_the_one_the_flag_names(uploaded, survivors):
    """The puppets know both shares they gave to the client."""
    flags = flags_of(*survivors)
    slots = {i: uploaded.signature(i, flags) for i in survivors}
    slots[ME] = uploaded.show_list(ME, flags)
    released = uploaded.release(ME, uploaded.request(flags, slots))
    for j, puppet in uploaded.puppets.items():
        seed_share, key_share = puppet.b_shares[ME], puppet.x_shares[ME]
        assert released[j] == (seed_share if j in survivors else key_share)
        assert released[j] != (key_share if j in survivors else seed_share)
    held = {j: uploaded.open_as_puppet(ME, j) for j in (1, 3, 4)}
    own_seed_share = interpolate({j: num(pair[1]) for j, pair in held.items()}, at=ME)
    assert num(released[ME]) == own_seed_share


@pytest.mark.parametrize("a", [True, False])
@pytest.mark.parametrize("survivors", [(1, 2, 3, 4), (1, 3, 5), (2, 3, 4)])
def test_the_releases_rebuild_one_secret_per_client_and_the_exact_sum(scene_for, survivors, a):
    """Five real clients; steps 1 to 3 of the unmasking are done here, not by the server code."""
    scene = scene_for(*IDS, defence_a=a).until_uploads()
    released = scene.finish(survivors)
    h = scene.h if a else None
    remaining = total(scene.uploads[i] for i in survivors)
    for j in IDS:
        values = {rebuild(released, j, three) for three in combinations(survivors, 3)}
        assert len(values) == 1
        secret = values.pop()
        gives_public_value = u3072(pow(2, secret, P)) == scene.pubs[j]
        if j in survivors:
            assert secret < 2**256
            assert not gives_public_value
            remaining = minus(remaining, own_mask(secret.to_bytes(32, "big"), ROUND, j))
        else:
            assert secret >= 2**256  # so it is not a seed
            assert gives_public_value
            for i in survivors:
                mask = pair_mask(u3072(pow(num(scene.pubs[i]), secret, P)), ROUND, i, j, h)
                remaining = minus(remaining, mask) if i < j else total([remaining, mask])
    assert np.array_equal(remaining, total(scene.clients[i].encoded_update for i in survivors))


def test_no_two_lists_can_both_reach_three_signatures():
    """Counting for DS-21: a client signs one valid list that contains it, or none."""
    lists = [set(c) for n in (3, 4, 5) for c in combinations(IDS, n)]
    for one, other in combinations(lists, 2):
        choices = [
            [None] + [name for name, members in (("one", one), ("other", other)) if i in members]
            for i in IDS
        ]
        for signed in product(*choices):
            assert min(signed.count("one"), signed.count("other")) < 3


@pytest.mark.parametrize("aim", ["own list", "larger list"])
@pytest.mark.parametrize("split", list(product("LR", repeat=3)), ids="".join)
def test_different_lists_never_give_both_secrets_of_a_client(scene_for, split, aim):
    """The left list declares 5 missing, the right one declares 1 missing.

    Clients 2, 3 and 4 are in both and see either. The server then asks each client either about
    the list it signed or about the one with more signatures, with every signature it holds.
    """
    scene = scene_for(*IDS).until_uploads()
    flags = {"L": flags_of(1, 2, 3, 4), "R": flags_of(2, 3, 4, 5)}
    shown = dict(zip(IDS, ("L", *split, "R")))
    signatures = {i: scene.show_list(i, flags[side]) for i, side in shown.items()}
    signers = {side: [i for i in IDS if shown[i] == side] for side in "LR"}
    larger = max("LR", key=lambda side: len(signers[side]))

    released_for = {"L": [], "R": []}
    for i, client in scene.clients.items():
        side = shown[i] if aim == "own list" else larger
        slots = {j: signatures[j] for j in signers[side]}
        slots[i] = signatures[i]
        reply = client.handle(MsgType.UNMASK_REQUEST, scene.request(flags[side], slots))
        if reply[0][0] == MsgType.UNMASK_SHARES:
            released_for[side].append(i)
        else:
            scene.assert_aborted(i, reply)
    # Left releases carry seed shares of 1 and key shares of 5, right ones the reverse.
    smaller = "R" if larger == "L" else "L"
    assert released_for[larger] == signers[larger]
    assert released_for[smaller] == []


# ---------------------------------------------------------------- 6. the self mask


@pytest.mark.parametrize("late", [1, 4])
def test_an_upload_declared_missing_stays_hidden_without_its_pairwise_masks(scene_for, late):
    """The server holds y_j, declares j missing, gets x_j and removes all four pairwise masks."""
    scene = scene_for(*IDS).until_uploads()
    survivors = [i for i in IDS if i != late]
    released = scene.finish(survivors)
    x = rebuild(released, late, survivors[:3])
    assert u3072(pow(2, x, P)) == scene.pubs[late]
    stripped = scene.uploads[late]
    for i in survivors:
        mask = pair_mask(u3072(pow(num(scene.pubs[i]), x, P)), ROUND, late, i, scene.h)
        stripped = minus(stripped, mask) if i > late else total([stripped, mask])
    update = scene.clients[late].encoded_update
    # Under a uniform mask about D / 2^32 positions agree by chance.
    assert np.count_nonzero(stripped == update) < 5


def test_what_hides_a_stripped_upload_is_exactly_the_self_mask(uploaded):
    """The same with known secrets: the pairwise masks are all gone and only self_i is left."""
    held = {j: uploaded.open_as_puppet(ME, j) for j in (1, 3, 4)}
    x = interpolate({j: num(pair[0]) for j, pair in held.items()})
    seed = interpolate({j: num(pair[1]) for j, pair in held.items()}).to_bytes(32, "big")
    stripped = uploaded.uploads[ME]
    for i in uploaded.puppets:
        mask = pair_mask(u3072(pow(num(uploaded.pubs[i]), x, P)), ROUND, ME, i, uploaded.h)
        stripped = minus(stripped, mask) if i > ME else total([stripped, mask])
    update = uploaded.clients[ME].encoded_update
    assert not np.array_equal(stripped, update)
    assert np.array_equal(minus(stripped, own_mask(seed, ROUND, ME)), update)


# ---------------------------------------------------------------- 7. the stated limit


@pytest.mark.parametrize("target", [1, 3])
def test_limit_two_rounds_with_different_lists_give_one_update(signing_keys, roster, target):
    """A LIMIT of the design, not a guarantee: the same model twice, once without the target."""
    server, clients = make_parties(signing_keys, roster)
    first = run_round(server, clients, ROUND)
    update = clients[target].encoded_update.copy()
    second = run_round(server, clients, ROUND + 1, dropouts={target: MsgType.MASKED_UPDATE})
    assert first.survivors == IDS
    assert target not in second.survivors
    assert np.any(update)
    assert np.array_equal(minus(first.raw_sum, second.raw_sum), update)


def test_limit_a_server_can_force_the_subtraction(signing_keys, roster):
    """The same LIMIT with nobody missing: the server ignores an upload that arrived."""
    _, clients = make_parties(signing_keys, roster)
    server = DifferencingServer(init_weights(3), RATE, 4)
    first = run_round(server, clients, ROUND)
    update = clients[4].encoded_update.copy()
    server.apply_result()
    second = run_round(server, clients, ROUND + 1)
    assert second.survivors == (1, 2, 3, 5)
    assert np.array_equal(difference_of_sums(first.raw_sum, second.raw_sum), update)
    assert np.array_equal(minus(first.raw_sum, second.raw_sum), update)


# ------------------------------------------------------------- 8. nothing before the shares (DS-24)


def assert_nothing_was_sent(scene, reply):
    scene.assert_aborted(ME, reply)
    assert scene.clients[ME].uploaded is False
    assert scene.clients[ME].encoded_update is None


@pytest.mark.parametrize("b", [True, False], ids=["B-on", "B-off"])
def test_a_round_message_before_the_share_list_aborts(scene_for, b):
    scene = scene_for(ME, defence_b=b).exchange_keys().collect_shares()
    assert scene.clients[ME].state is ClientState.WAIT_SHARE_LIST
    assert_nothing_was_sent(scene, scene.clients[ME].handle(MsgType.ROUND_MSG, scene.message))


@pytest.mark.parametrize("b", [True, False], ids=["B-on", "B-off"])
@pytest.mark.parametrize("sender", [1, 3, 4, 5])
def test_one_flipped_bit_in_one_share_entry_stops_the_client(scene_for, sender, b):
    """In the nonce, in either share and in the tag; the other three entries are valid."""
    for position in (0, 12, 12 + 384, 795):
        scene = scene_for(ME, defence_b=b).exchange_keys().collect_shares()
        entry = bytearray(scene.entries[sender, ME])
        entry[position] ^= 1
        body = scene.share_list(ME, **{f"from_{sender}": bytes(entry)})
        assert_nothing_was_sent(scene, scene.clients[ME].handle(MsgType.SHARE_LIST, body))


BAD_SEALINGS = {
    "another-round": lambda s: {"r": ROUND - 1},
    "another-sender": lambda s: {"sender": 3},
    "another-receiver": lambda s: {"receiver": 5},
    "the-other-direction": lambda s: {"sender": ME, "receiver": 4},
    "another-key-list": lambda s: {"t": hashlib.sha256(s.t).digest()},
    "mask-key-of-the-sender": lambda s: {"exponent": s.puppets[4].x},
    "mask-key-of-the-receiver": lambda s: {"peer": s.pubs[ME]},
}


@pytest.mark.parametrize("kind", BAD_SEALINGS)
def test_an_entry_sealed_for_another_place_stops_the_client(scene_for, kind):
    """DS-18, DS-19, DS-24: genuine shares, sealed by the right client with one value changed."""
    scene = scene_for(ME).exchange_keys().collect_shares()
    pair = scene.puppets[4].pair_for(ME)
    entry = scene.puppet_entry(4, ME, pair, **BAD_SEALINGS[kind](scene))
    reply = scene.clients[ME].handle(MsgType.SHARE_LIST, scene.share_list(ME, from_4=entry))
    assert_nothing_was_sent(scene, reply)


@pytest.mark.parametrize("which", ["mask key", "seed"])
def test_a_sealed_share_that_is_not_below_q_stops_the_client(scene_for, which):
    """The value plus q is the same modulo q, so nothing but the range check can object."""
    scene = scene_for(ME).exchange_keys().collect_shares()
    x_share, b_share = scene.puppets[4].x_shares[ME], scene.puppets[4].b_shares[ME]
    if which == "mask key":
        x_share = u3072(num(x_share) + Q)
    else:
        b_share = u3072(num(b_share) + Q)
    entry = scene.puppet_entry(4, ME, x_share + b_share)
    reply = scene.clients[ME].handle(MsgType.SHARE_LIST, scene.share_list(ME, from_4=entry))
    assert_nothing_was_sent(scene, reply)


@pytest.mark.parametrize("fault", ["round", "swapped", "repeated", "three-entries", "long"])
def test_a_malformed_share_list_stops_the_client(scene_for, fault):
    scene = scene_for(ME).exchange_keys().collect_shares()
    good = scene.share_list(ME)
    entries = scene.entries
    body = {
        "round": u64(ROUND + 1) + good[8:],
        "swapped": scene.share_list(ME, from_1=entries[3, ME], from_3=entries[1, ME]),
        "repeated": scene.share_list(ME, from_5=entries[4, ME]),
        "three-entries": good[:-796],
        "long": good + b"\0",
    }[fault]
    assert_nothing_was_sent(scene, scene.clients[ME].handle(MsgType.SHARE_LIST, body))


def test_the_share_list_of_an_earlier_round_stops_the_client(scene_for):
    """The entries are from round 7 and the header says round 8."""
    scene = scene_for(ME).exchange_keys().collect_shares()
    old = scene.share_list(ME)
    scene.clients[ME].on_timeout()
    scene.r = ROUND + 1
    scene.exchange_keys().collect_shares()
    reply = scene.clients[ME].handle(MsgType.SHARE_LIST, u64(ROUND + 1) + old[8:])
    assert_nothing_was_sent(scene, reply)
