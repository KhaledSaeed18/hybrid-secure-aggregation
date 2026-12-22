"""Fixed-point encoding of updates (design specification, section 8)."""

import numpy as np

from secagg.errors import ProtocolError
from secagg.params import CLIP, D, MODULUS, SCALE


def encode_update(u: np.ndarray) -> np.ndarray:
    """Turn a float64 update of shape (D,) into uint32 fixed-point values.

    Each client clips its own values, so the overflow bound does not depend on
    what the server sends. The conversion goes through int64 (DS-14) because a
    direct float to uint32 cast turns negative values into 0.
    """
    if u.dtype != np.float64 or u.shape != (D,):
        raise ValueError("update must be a float64 array of shape (D,)")
    if not np.isfinite(u).all():
        raise ProtocolError("update contains a value that is not finite")
    rounded = np.rint(np.clip(u, -CLIP, CLIP) * SCALE)  # round half to even
    return (rounded.astype(np.int64) % MODULUS).astype(np.uint32)


def to_signed(q: np.ndarray) -> np.ndarray:
    """Read uint32 values as signed numbers in [-2^31, 2^31), returned as int64."""
    if q.dtype != np.uint32:
        raise ValueError("values must be uint32")
    values = q.astype(np.int64)
    return np.where(values >= MODULUS // 2, values - MODULUS, values)


def add_mod(vectors: list[np.ndarray]) -> np.ndarray:
    """Add uint32 vectors element by element modulo 2^32.

    Array arithmetic on uint32 wraps around, which is exactly reduction modulo
    2^32, and NumPy gives no warning for it.
    """
    if not vectors:
        raise ValueError("no vectors to add")
    for v in vectors:
        if v.dtype != np.uint32 or v.shape != vectors[0].shape:
            raise ValueError("vectors must be uint32 arrays of equal shape")
    total = np.zeros_like(vectors[0])
    for v in vectors:
        total += v
    return total


def decode_sum(s: np.ndarray) -> np.ndarray:
    """Turn a uint32 sum back into float64.

    The result is exact because the true sum always fits in the signed 32-bit
    range (section 8, bound). to_signed rejects any type other than uint32.
    """
    return to_signed(s) / SCALE
