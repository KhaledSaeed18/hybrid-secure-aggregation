"""Mask keys, mask vectors and masking (specification, section 7).

DS-10: written from the primitives, without code from a federated learning framework.
"""

import numpy as np
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from secagg.cohort import Cohort
from secagg.kex import encode_id
from secagg.params import (
    AES_KEY_BYTES,
    CTR_INITIAL_BLOCK,
    D,
    DH_BYTES,
    HASH_BYTES,
    LABEL_MASK,
)
from secagg.wire import ELEMENT_BYTES, pack_round


def derive_key(secret: bytes, info: bytes) -> bytes:
    """Derive an AES-256 key from a secret with HKDF and SHA-256.

    No salt is needed because every secret used here already has high entropy (section 7).
    `info` names the purpose of the key, so one secret gives unrelated keys for two purposes.
    """
    hkdf = HKDF(algorithm=hashes.SHA256(), length=AES_KEY_BYTES, salt=None, info=info)
    return hkdf.derive(secret)


def derive_mask_key(
    secret: bytes, round_no: int, i: int, j: int, fingerprint: bytes | None
) -> bytes:
    """Derive the mask key that clients i and j share in one round.

    HKDF turns the DH secret, which is not uniform, into a uniform AES-256 key. The info
    field makes the key specific to the round and the pair (DS-9).

    With a fingerprint (defence A on), two clients that received different round messages
    get different keys, so their masks do not cancel and the sum stays hidden.
    """
    if len(secret) != DH_BYTES:
        raise ValueError(f"the DH secret must have {DH_BYTES} bytes")
    if i == j:
        raise ValueError("a mask key needs two different clients")
    if fingerprint is not None and len(fingerprint) != HASH_BYTES:
        raise ValueError(f"the fingerprint must have {HASH_BYTES} bytes")

    # The smaller id comes first, so both clients of the pair build the same info.
    info = LABEL_MASK + pack_round(round_no) + encode_id(min(i, j)) + encode_id(max(i, j))
    # The flag keeps keys made with and without defence A apart.
    if fingerprint is None:
        info += b"\x00"
    else:
        info += b"\x01" + fingerprint
    return derive_key(secret, info)


def mask_vector(key: bytes, length: int = D) -> np.ndarray:
    """Expand a mask key into `length` pseudorandom uint32 values.

    Encrypting zeros with AES-256-CTR gives the plain keystream. Starting the counter at
    zero is safe only because every key is used for one vector (DS-9). Four bytes give a
    uniform value modulo 2^32, so there is no bias.
    """
    if len(key) != AES_KEY_BYTES:
        raise ValueError(f"the mask key must have {AES_KEY_BYTES} bytes")
    encryptor = Cipher(algorithms.AES(key), modes.CTR(CTR_INITIAL_BLOCK)).encryptor()
    keystream = encryptor.update(bytes(ELEMENT_BYTES * length)) + encryptor.finalize()
    return np.frombuffer(keystream, dtype=">u4").astype(np.uint32)


def apply_masks(
    q: np.ndarray, own_id: int, masks: dict[int, np.ndarray], cohort: Cohort
) -> np.ndarray:
    """Return q plus the masks shared with larger ids minus those shared with smaller ids.

    One client of each pair adds the mask and the other subtracts it, so all masks cancel
    in the sum of all clients. uint32 arrays wrap around, which is exactly arithmetic
    modulo 2^32. The inputs are not modified.
    """
    cohort.check_id(own_id)
    if q.dtype != np.uint32 or q.ndim != 1:
        raise ValueError("the update must be a one-dimensional uint32 array")
    # Exactly one mask per other client. A missing mask would leave the update
    # less protected without any error, so it is refused here.
    if set(masks) != set(cohort.ids) - {own_id}:
        raise ValueError(f"masks are needed for exactly the {cohort.n - 1} other clients")

    masked = q.copy()
    for j, mask in masks.items():
        if mask.dtype != np.uint32 or mask.shape != q.shape:
            raise ValueError("a mask must be a uint32 array of the same length as the update")
        if j > own_id:
            masked += mask
        else:
            masked -= mask
    return masked
