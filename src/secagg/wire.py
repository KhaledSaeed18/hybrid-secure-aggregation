"""Frames on the wire and the encoding of basic fields (design specification, section 4).

A frame is a 4-byte length, a 1-byte type and the body. The length counts the
type byte and the body. All integers are big-endian with fixed widths (DS-12).
"""

import contextlib
import enum
import socket
import struct
import time

import numpy as np

from secagg.errors import ProtocolError
from secagg.params import MAX_FRAME_BYTES, MODULUS_BITS, TIMEOUT_SECONDS

LENGTH = struct.Struct(">I")
ROUND_BYTES = 8
ID_BYTES = 1
ELEMENT_BYTES = MODULUS_BITS // 8  # one value of a masked update or a sum: 4


class MsgType(enum.IntEnum):
    """The message types of section 4, and of section 12b from 10 on."""

    HELLO = 0
    ROUND_START = 1
    KEY_ADVERT = 2
    KEY_LIST = 3
    ROUND_MSG = 4
    FINGERPRINT = 5
    FINGERPRINT_LIST = 6
    MASKED_UPDATE = 7
    RESULT = 8
    ABORT = 9
    # Only in a round with dropout recovery (section 12b).
    SHARES = 10
    SHARE_LIST = 11
    SURVIVORS = 12
    SURVIVOR_SIG = 13
    UNMASK_REQUEST = 14
    UNMASK_SHARES = 15


def pack_frame(msg_type: MsgType, body: bytes) -> bytes:
    """Build one frame. The maximum applies to the value of the length field.

    An unknown type raises ValueError, so we never build a frame that unpack_frame rejects.
    """
    msg_type = MsgType(msg_type)
    if 1 + len(body) > MAX_FRAME_BYTES:
        raise ValueError("frame too large")
    return LENGTH.pack(1 + len(body)) + bytes([msg_type]) + body


def _check_length(length: int) -> None:
    """Reject a length field that is 0 (no type byte) or above the maximum."""
    if length == 0 or length > MAX_FRAME_BYTES:
        raise ProtocolError("bad frame length")


def _split_payload(payload: bytes) -> tuple[MsgType, bytes]:
    """Split type byte and body, rejecting an unknown type."""
    try:
        msg_type = MsgType(payload[0])
    except ValueError:
        raise ProtocolError("unknown message type") from None
    return msg_type, payload[1:]


def unpack_frame(frame: bytes) -> tuple[MsgType, bytes]:
    """Read one complete frame back into (type, body)."""
    if len(frame) < LENGTH.size:
        raise ProtocolError("frame too short")
    (length,) = LENGTH.unpack_from(frame)
    _check_length(length)
    if length != len(frame) - LENGTH.size:
        raise ProtocolError("length field does not match the frame")
    return _split_payload(frame[LENGTH.size:])


def _restore_timeout(sock: socket.socket, old_timeout: float | None) -> None:
    """Give the socket its old timeout back. On a closed socket there is nothing to restore."""
    with contextlib.suppress(OSError):
        sock.settimeout(old_timeout)


def send_frame(
    sock: socket.socket, msg_type: MsgType, body: bytes, timeout: float = TIMEOUT_SECONDS
) -> None:
    """Send one frame completely, within the timeout.

    Without a timeout, a peer that stops reading could block us forever. After an error
    part of the frame may already be sent, so the connection cannot be used any more.
    """
    frame = pack_frame(msg_type, body)
    old_timeout = sock.gettimeout()
    try:
        sock.settimeout(timeout)
        sock.sendall(frame)  # the timeout covers the whole call, not each part
    except TimeoutError:
        raise ProtocolError("timeout") from None
    except OSError:
        raise ProtocolError("connection failed") from None
    finally:
        _restore_timeout(sock, old_timeout)


def _recv_exact(sock: socket.socket, n: int, deadline: float | None) -> bytes:
    """Read exactly n bytes before the deadline; one recv may return only a part.

    A deadline of None means that there is no limit.
    """
    data = bytearray()
    while len(data) < n:
        remaining = None if deadline is None else deadline - time.monotonic()
        if remaining is not None and remaining <= 0:
            raise ProtocolError("timeout")
        sock.settimeout(remaining)
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ProtocolError("connection closed")
        data += chunk
    return bytes(data)


def recv_frame(
    sock: socket.socket, timeout: float | None = TIMEOUT_SECONDS
) -> tuple[MsgType, bytes]:
    """Read exactly one frame from the socket.

    The timeout is for the whole frame, so a peer that sends one byte at a time
    cannot keep the round waiting. With None, the wait for the first byte has no
    limit, because an idle client does not know when the next round begins. The
    rest must still arrive within TIMEOUT_SECONDS, so half a frame cannot hang it.

    The length is checked before the body is read, so a bad peer cannot make us
    allocate a huge buffer. The socket gets its old timeout back, so later calls
    are not cut short by what was left here.
    """
    old_timeout = sock.gettimeout()
    try:
        if timeout is None:
            start = _recv_exact(sock, 1, None)
            deadline = time.monotonic() + TIMEOUT_SECONDS
        else:
            start = b""
            deadline = time.monotonic() + timeout
        prefix = start + _recv_exact(sock, LENGTH.size - len(start), deadline)
        (length,) = LENGTH.unpack(prefix)
        _check_length(length)
        payload = _recv_exact(sock, length, deadline)
    except TimeoutError:
        raise ProtocolError("timeout") from None
    except OSError:
        raise ProtocolError("connection failed") from None
    finally:
        _restore_timeout(sock, old_timeout)
    return _split_payload(payload)


def pack_round(round_no: int) -> bytes:
    """Encode a round number as 8 bytes."""
    if not 0 <= round_no < 2**64:
        raise ValueError("round number out of range")
    return round_no.to_bytes(ROUND_BYTES, "big")


def pack_id(client_id: int) -> bytes:
    """Encode a client id as 1 byte (0 stands for the server in ABORT)."""
    if not 0 <= client_id <= 255:
        raise ValueError("client id out of range")
    return client_id.to_bytes(ID_BYTES, "big")


def split_evenly(data: bytes, size: int) -> list[bytes]:
    """Cut a field of equal entries into its entries."""
    return [data[start : start + size] for start in range(0, len(data), size)]


def vector_to_bytes(v: np.ndarray) -> bytes:
    """Encode a uint32 vector as 4 big-endian bytes per element."""
    if v.dtype != np.uint32:
        raise ValueError("vector must be uint32")
    return v.astype(">u4").tobytes()


def bytes_to_vector(data: bytes, length: int) -> np.ndarray:
    """Decode exactly `length` big-endian values into a new native uint32 array."""
    if len(data) != ELEMENT_BYTES * length:
        raise ProtocolError("vector has the wrong length")
    return np.frombuffer(data, dtype=">u4").astype(np.uint32)
