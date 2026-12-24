"""The round message and its fingerprint (design specification, section 5)."""

import hashlib
import struct
from dataclasses import dataclass

import numpy as np

from secagg.errors import ProtocolError
from secagg.params import (
    ACTIVATION_RELU,
    BATCH_SIZE,
    CLIENT_IDS,
    LOSS_SOFTMAX_CROSS_ENTROPY,
    MAX_LOCAL_STEPS,
    N_CLIENTS,
    N_HIDDEN,
    N_IN,
    N_OUT,
    ROUNDMSG_BYTES,
    ROUNDMSG_HEADER_BYTES,
    ROUNDMSG_MAGIC,
    WEIGHT_LIMIT,
)

# magic, round, client count, ids, inputs, hidden, outputs, activation, loss,
# learning rate, local steps, batch size. ">" means big-endian with no padding.
HEADER = struct.Struct(f">{len(ROUNDMSG_MAGIC)}sQB{N_CLIENTS}sIIIBBdII")
assert HEADER.size == ROUNDMSG_HEADER_BYTES

# W1, b1, W2, b2 in the order they appear in the message.
SHAPES = ((N_HIDDEN, N_IN), (N_HIDDEN,), (N_OUT, N_HIDDEN), (N_OUT,))


@dataclass(frozen=True, eq=False)
class RoundMessage:
    """Everything the server sends that influences what a client computes (DS-7).

    eq=False: a generated == would compare whole arrays and raise. Two messages are
    compared by their bytes or fingerprints instead.
    """

    round_no: int
    learning_rate: float
    W1: np.ndarray
    b1: np.ndarray
    W2: np.ndarray
    b2: np.ndarray
    local_steps: int  # no default, so that nobody can forget to pass it on


def encode(msg: RoundMessage) -> bytes:
    """Build the fixed byte layout of section 5 from a RoundMessage.

    Only the server side builds messages. It does not check the learning rate, the
    weights or the limit on the local steps: the receiver must check them anyway.
    """
    if not 0 <= msg.round_no < 2**64:
        raise ValueError("round number out of range")
    if not isinstance(msg.local_steps, int) or not 0 <= msg.local_steps < 2**32:
        raise ValueError("the number of local steps must be an unsigned 32-bit integer")
    weights = (msg.W1, msg.b1, msg.W2, msg.b2)
    for array, shape in zip(weights, SHAPES):
        if array.dtype != np.float64 or array.shape != shape:
            raise ValueError("weights must be float64 arrays of the model shapes")
    header = HEADER.pack(
        ROUNDMSG_MAGIC,
        msg.round_no,
        N_CLIENTS,
        bytes(CLIENT_IDS),
        N_IN,
        N_HIDDEN,
        N_OUT,
        ACTIVATION_RELU,
        LOSS_SOFTMAX_CROSS_ENTROPY,
        msg.learning_rate,
        msg.local_steps,
        BATCH_SIZE,
    )
    # tobytes() writes row by row, which is the order the layout requires.
    return header + b"".join(array.astype(">f8").tobytes() for array in weights)


def parse(data: bytes, expected_round: int) -> RoundMessage:
    """Check a received round message rule by rule and return its contents.

    Any broken rule raises ProtocolError, so nothing is partly accepted.
    """
    # The length is fixed, so there can be no trailing or missing bytes.
    if len(data) != ROUNDMSG_BYTES:
        raise ProtocolError("round message has the wrong length")
    (magic, round_no, count, ids, n_in, n_hidden, n_out, activation, loss,
     learning_rate, local_steps, batch_size) = HEADER.unpack_from(data)
    if magic != ROUNDMSG_MAGIC:
        raise ProtocolError("wrong magic")
    if round_no != expected_round:
        raise ProtocolError("wrong round number")
    if count != N_CLIENTS or ids != bytes(CLIENT_IDS):
        raise ProtocolError("wrong participant list")  # DS-5
    if (n_in, n_hidden, n_out) != (N_IN, N_HIDDEN, N_OUT):
        raise ProtocolError("wrong model structure")
    if activation != ACTIVATION_RELU or loss != LOSS_SOFTMAX_CROSS_ENTROPY:
        raise ProtocolError("wrong activation or loss")
    # A NaN fails every comparison, so this one test also rejects NaN and infinity.
    if not 0.0 <= learning_rate <= 1.0:
        raise ProtocolError("learning rate out of range")
    # DS-1: the server chooses the number, but only up to the limit built in here.
    if not 1 <= local_steps <= MAX_LOCAL_STEPS:
        raise ProtocolError("number of local steps out of range")
    if batch_size != BATCH_SIZE:
        raise ProtocolError("wrong batch size")

    weights = []
    offset = ROUNDMSG_HEADER_BYTES
    for shape in SHAPES:
        size = int(np.prod(shape))
        # astype makes a native float64 copy that does not share memory with data.
        array = np.frombuffer(data, dtype=">f8", count=size, offset=offset)
        array = array.astype(np.float64).reshape(shape)
        if not np.isfinite(array).all():
            raise ProtocolError("a weight is not finite")
        # DS-15: a larger weight could make the update overflow for some samples only, and
        # the abort would then tell the server something about the sample.
        if (np.abs(array) > WEIGHT_LIMIT).any():
            raise ProtocolError("a weight is above the limit")
        weights.append(array)
        offset += 8 * size
    return RoundMessage(round_no, learning_rate, *weights, local_steps=local_steps)


def fingerprint(data: bytes) -> bytes:
    """Return SHA-256 of the exact bytes received (DS-6).

    Re-encoding a parsed message could map two different received strings to the
    same bytes, and hashing the received bytes avoids that. Collisions in SHA-256
    exist in principle, but finding one is infeasible.
    """
    return hashlib.sha256(data).digest()
