"""Signatures, public-key encoding and the roster (design specification, sections 2 and 3)."""
import base64
import json

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

from secagg.identity import (
    Roster,
    generate_signing_key,
    public_key_from_der,
    public_key_to_der,
    sign,
    verify,
)

MESSAGE = b"a message to sign"


def pss(salt_length=32):
    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=salt_length)


def der_of(public_key):
    """SubjectPublicKeyInfo DER, made with the library directly."""
    return public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def roster_document(public_keys):
    """The roster file content that the specification describes, built by hand."""
    clients = {
        str(i): base64.b64encode(der_of(key)).decode("ascii") for i, key in public_keys.items()
    }
    return {"version": 1, "clients": clients}


def write_json(path, document):
    path.write_text(json.dumps(document))
    return path


@pytest.fixture(scope="module")
def short_public_key():
    """An RSA key that is too short: 2048 bits."""
    return rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()


@pytest.fixture(scope="module")
def exponent_three_public_key():
    """An RSA-3072 key with the wrong public exponent."""
    return rsa.generate_private_key(public_exponent=3, key_size=3072).public_key()


# --- key generation and signatures


def test_a_generated_key_is_rsa_3072_with_exponent_65537():
    """Section 2: RSA with a 3072-bit modulus and e = 65537."""
    key = generate_signing_key()
    assert isinstance(key, rsa.RSAPrivateKey)
    assert key.key_size == 3072
    assert key.public_key().public_numbers().e == 65537


def test_a_signature_is_384_bytes(signing_keys):
    """DS-12: a signature is 384 bytes."""
    assert len(sign(signing_keys[1], MESSAGE)) == 384


def test_verify_accepts_a_signature_made_by_sign(signing_keys, public_keys):
    """Section 2: normal operation of the signature."""
    assert verify(public_keys[1], MESSAGE, sign(signing_keys[1], MESSAGE)) is True


def test_sign_uses_pss_with_sha256_and_a_32_byte_salt(signing_keys, public_keys):
    """Section 2: a direct library call with the specified parameters accepts the signature."""
    signature = sign(signing_keys[1], MESSAGE)
    public_keys[1].verify(signature, MESSAGE, pss(), hashes.SHA256())  # raises if invalid


def test_verify_accepts_a_signature_made_directly_with_the_library(signing_keys, public_keys):
    """Section 2: verify uses the specified parameters."""
    signature = signing_keys[1].sign(MESSAGE, pss(), hashes.SHA256())
    assert verify(public_keys[1], MESSAGE, signature) is True


def test_two_signatures_of_the_same_message_differ(signing_keys):
    """Section 2: the padding is randomized."""
    assert sign(signing_keys[1], MESSAGE) != sign(signing_keys[1], MESSAGE)


def test_verify_rejects_a_changed_message(signing_keys, public_keys):
    """Section 13: forged signature."""
    signature = sign(signing_keys[1], MESSAGE)
    assert verify(public_keys[1], MESSAGE + b"!", signature) is False


@pytest.mark.parametrize("position", [0, 200, 383])
def test_verify_rejects_a_signature_with_one_changed_bit(signing_keys, public_keys, position):
    """Section 13: forged signature."""
    signature = bytearray(sign(signing_keys[1], MESSAGE))
    signature[position] ^= 1
    assert verify(public_keys[1], MESSAGE, bytes(signature)) is False


def test_verify_rejects_a_signature_by_another_key(signing_keys, public_keys):
    """Section 13: signature by the wrong key."""
    assert verify(public_keys[1], MESSAGE, sign(signing_keys[2], MESSAGE)) is False


@pytest.mark.parametrize("length", [0, 1, 383, 385, 768])
def test_verify_returns_false_for_a_signature_of_the_wrong_length(
    signing_keys, public_keys, length
):
    """DS-12: a signature is exactly 384 bytes; verify does not raise."""
    signature = (sign(signing_keys[1], MESSAGE) * 2)[:length]
    assert verify(public_keys[1], MESSAGE, signature) is False


def test_verify_returns_false_for_a_signature_value_above_the_modulus(public_keys):
    """Section 13: forged signature; verify does not raise."""
    assert verify(public_keys[1], MESSAGE, b"\xff" * 384) is False


def test_verify_rejects_a_pss_signature_with_another_salt_length(signing_keys, public_keys):
    """Section 2: the salt is 32 bytes."""
    signature = signing_keys[1].sign(MESSAGE, pss(salt_length=20), hashes.SHA256())
    assert verify(public_keys[1], MESSAGE, signature) is False


def test_verify_rejects_a_pkcs1_v15_signature(signing_keys, public_keys):
    """Section 2: the only signature scheme is RSA-PSS."""
    signature = signing_keys[1].sign(MESSAGE, padding.PKCS1v15(), hashes.SHA256())
    assert verify(public_keys[1], MESSAGE, signature) is False


# --- public keys as bytes


def test_public_key_to_der_gives_subject_public_key_info(public_keys):
    """Section 3: public keys are stored as DER."""
    assert public_key_to_der(public_keys[1]) == der_of(public_keys[1])


def test_public_key_from_der_restores_the_key(public_keys):
    """Section 3: public keys are stored as DER."""
    restored = public_key_from_der(der_of(public_keys[1]))
    assert restored.public_numbers() == public_keys[1].public_numbers()


def test_public_key_from_der_rejects_a_2048_bit_key(short_public_key):
    """Section 2: the modulus is 3072 bits."""
    with pytest.raises(ValueError):
        public_key_from_der(der_of(short_public_key))


def test_public_key_from_der_rejects_another_public_exponent(exponent_three_public_key):
    """Section 2: e = 65537."""
    with pytest.raises(ValueError):
        public_key_from_der(der_of(exponent_three_public_key))


def test_public_key_from_der_rejects_a_key_that_is_not_rsa():
    """Section 2: signing keys are RSA keys."""
    elliptic_curve_key = ec.generate_private_key(ec.SECP256R1()).public_key()
    with pytest.raises(ValueError):
        public_key_from_der(der_of(elliptic_curve_key))


@pytest.mark.parametrize("bad_der", [b"", b"not a key"])
def test_public_key_from_der_rejects_bytes_that_are_not_a_key(bad_der):
    """Section 3: malformed public key."""
    with pytest.raises(ValueError):
        public_key_from_der(bad_der)


def test_public_key_from_der_rejects_a_truncated_key(public_keys):
    """Section 3: malformed public key."""
    with pytest.raises(ValueError):
        public_key_from_der(der_of(public_keys[1])[:-1])


# --- the roster in memory


def test_the_roster_returns_the_key_of_each_client(roster, public_keys):
    """Section 3: the roster holds the public keys by client id."""
    for client_id in (1, 2, 3, 4, 5):
        assert der_of(roster.public_key(client_id)) == der_of(public_keys[client_id])


@pytest.mark.parametrize("unknown_id", [0, 6])
def test_the_roster_has_no_key_for_an_unknown_id(roster, unknown_id):
    """Section 2: identifiers are 1 to 5."""
    with pytest.raises((KeyError, ValueError)):
        roster.public_key(unknown_id)


def test_a_roster_with_a_missing_client_in_the_middle_is_rejected(public_keys):
    """Section 2, DS-28: the identifiers are exactly 1 to n."""
    keys = dict(public_keys)
    del keys[3]
    with pytest.raises(ValueError):
        Roster(keys)


def test_a_roster_of_two_or_eight_clients_is_rejected(all_signing_keys, outsider_key):
    """Section 2, DS-28: from 3 to 7 clients."""
    keys = {i: key.public_key() for i, key in all_signing_keys.items()}
    with pytest.raises(ValueError):
        Roster({1: keys[1], 2: keys[2]})
    with pytest.raises(ValueError):
        Roster({**keys, 8: outsider_key.public_key()})


def test_a_roster_with_five_keys_but_a_wrong_id_is_rejected(public_keys):
    """Section 2: the identifiers are exactly 1 to 5."""
    keys = dict(public_keys)
    keys[0] = keys.pop(5)
    with pytest.raises(ValueError):
        Roster(keys)


def test_a_roster_with_a_2048_bit_key_is_rejected(public_keys, short_public_key):
    """Section 2: the modulus is 3072 bits."""
    with pytest.raises(ValueError):
        Roster({**public_keys, 3: short_public_key})


def test_a_roster_with_another_public_exponent_is_rejected(public_keys, exponent_three_public_key):
    """Section 2: e = 65537."""
    with pytest.raises(ValueError):
        Roster({**public_keys, 3: exponent_three_public_key})


def test_rosters_with_the_same_keys_are_equal(roster, public_keys):
    """Section 3: a roster is its five public keys."""
    assert roster == Roster(dict(public_keys))


def test_rosters_with_one_different_key_are_not_equal(roster, public_keys, outsider_key):
    """Section 3: a roster is its five public keys."""
    assert roster != Roster({**public_keys, 5: outsider_key.public_key()})


def test_rosters_with_the_same_keys_under_other_ids_are_not_equal(roster, public_keys):
    """Section 3: each key belongs to one client id."""
    swapped = {**public_keys, 1: public_keys[2], 2: public_keys[1]}
    assert roster != Roster(swapped)


# --- the roster file


def test_the_saved_roster_has_the_specified_json_content(roster, public_keys, tmp_path):
    """Section 3: roster.json holds the five public keys (DER, base64) by client id."""
    path = tmp_path / "roster.json"
    roster.save(path)
    assert json.loads(path.read_text()) == roster_document(public_keys)


def test_a_roster_file_written_by_hand_loads(roster, public_keys, tmp_path):
    """Section 3: load reads the specified format, not only what save wrote."""
    path = write_json(tmp_path / "roster.json", roster_document(public_keys))
    assert Roster.load(path) == roster


def test_a_saved_roster_loads_as_an_equal_roster(roster, tmp_path):
    """Section 3: the setup script writes the roster and each client reads it."""
    path = tmp_path / "roster.json"
    roster.save(path)
    assert Roster.load(path) == roster


@pytest.mark.parametrize("content", [b"", b"{", b"\xff\xfe\x00", b"[]", b"{}", b"null"])
def test_a_file_that_is_not_a_roster_object_is_rejected(tmp_path, content):
    """Section 3: malformed roster file."""
    path = tmp_path / "roster.json"
    path.write_bytes(content)
    with pytest.raises(ValueError):
        Roster.load(path)


def test_a_roster_file_with_another_version_is_rejected(public_keys, tmp_path):
    """Section 3: the file version is 1."""
    document = roster_document(public_keys)
    document["version"] = 2
    with pytest.raises(ValueError):
        Roster.load(write_json(tmp_path / "roster.json", document))


def test_a_roster_file_without_a_version_is_rejected(public_keys, tmp_path):
    """Section 3: the file version is 1."""
    document = roster_document(public_keys)
    del document["version"]
    with pytest.raises(ValueError):
        Roster.load(write_json(tmp_path / "roster.json", document))


def test_a_roster_file_with_a_missing_client_is_rejected(public_keys, tmp_path):
    """Section 2: exactly five clients."""
    document = roster_document(public_keys)
    del document["clients"]["4"]
    with pytest.raises(ValueError):
        Roster.load(write_json(tmp_path / "roster.json", document))


def test_a_roster_file_with_a_sixth_client_is_rejected(public_keys, outsider_key, tmp_path):
    """Section 2: exactly five clients."""
    document = roster_document({**public_keys, 6: outsider_key.public_key()})
    with pytest.raises(ValueError):
        Roster.load(write_json(tmp_path / "roster.json", document))


@pytest.mark.parametrize("bad_clients", [None, 5, "text", ["1", "2", "3", "4", "5"]])
def test_a_roster_file_whose_clients_are_not_an_object_is_rejected(tmp_path, bad_clients):
    """Section 3: malformed roster file."""
    document = {"version": 1, "clients": bad_clients}
    with pytest.raises(ValueError):
        Roster.load(write_json(tmp_path / "roster.json", document))


@pytest.mark.parametrize("bad_entry", [None, 5, "", "abc", "bm90IGEga2V5"])
def test_a_roster_file_with_an_entry_that_is_not_a_key_is_rejected(
    public_keys, tmp_path, bad_entry
):
    """Section 3: every entry is the base64 of a DER public key ("bm90IGEga2V5" is "not a key")."""
    document = roster_document(public_keys)
    document["clients"]["3"] = bad_entry
    with pytest.raises(ValueError):
        Roster.load(write_json(tmp_path / "roster.json", document))


def test_a_roster_file_with_a_foreign_character_in_the_base64_is_rejected(public_keys, tmp_path):
    """Section 3: the entry must be valid base64; a stray character is not skipped."""
    document = roster_document(public_keys)
    document["clients"]["3"] = "!" + document["clients"]["3"]
    with pytest.raises(ValueError):
        Roster.load(write_json(tmp_path / "roster.json", document))


def test_a_roster_file_with_a_2048_bit_key_is_rejected(public_keys, short_public_key, tmp_path):
    """Section 2: the modulus is 3072 bits."""
    document = roster_document({**public_keys, 3: short_public_key})
    with pytest.raises(ValueError):
        Roster.load(write_json(tmp_path / "roster.json", document))


# --- strict roster contents


def test_a_roster_in_which_two_clients_share_a_key_is_rejected(public_keys):
    """Section 3: each client has its own signing key."""
    with pytest.raises(ValueError):
        Roster({**public_keys, 2: public_keys[1]})


@pytest.mark.parametrize("version", [True, 1.0, 2, None], ids=["true", "1.0", "2", "missing"])
def test_a_roster_file_whose_version_is_not_the_integer_1_is_rejected(
    public_keys, tmp_path, version
):
    """Section 3: the file version is the integer 1."""
    document = roster_document(public_keys)
    if version is None:
        del document["version"]
    else:
        document["version"] = version
    with pytest.raises(ValueError):
        Roster.load(write_json(tmp_path / "roster.json", document))


def test_a_roster_file_with_a_duplicated_client_entry_is_rejected(public_keys, tmp_path):
    """Section 3: one key per client id; a second entry must not silently replace the first."""
    text = json.dumps(roster_document(public_keys))
    second_key = roster_document(public_keys)["clients"]["1"]
    doubled = text.replace('"clients": {', '"clients": {"1": "%s", ' % second_key)
    assert doubled != text
    path = tmp_path / "roster.json"
    path.write_text(doubled)
    with pytest.raises(ValueError):
        Roster.load(path)


def test_a_deeply_nested_roster_file_is_rejected_with_a_value_error(tmp_path):
    """Section 3: every malformed roster file ends in the same kind of error."""
    path = tmp_path / "roster.json"
    path.write_text("[" * 100000)
    with pytest.raises(ValueError):
        Roster.load(path)
