"""Frames on the wire (design specification, section 4). Framing only.

A frame is a 4-byte length, a 1-byte type and the body. The length counts the
type byte and the body. All integers are big-endian with fixed widths (DS-12).
"""

import enum
import socket
import struct
import time

import numpy as np

from secagg.errors import ProtocolError
from secagg.params import MAX_FRAME_BYTES, TIMEOUT_SECONDS

LENGTH = struct.Struct(">I")


class MsgType(enum.IntEnum):
    """The message types of section 4."""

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


def pack_frame(msg_type: MsgType, body: bytes) -> bytes:
    """Build one frame. The maximum applies to the value of the length field."""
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


def send_frame(sock: socket.socket, msg_type: MsgType, body: bytes) -> None:
    """Send one frame completely."""
    sock.sendall(pack_frame(msg_type, body))


def _recv_exact(sock: socket.socket, n: int, deadline: float) -> bytes:
    """Read exactly n bytes before the deadline; one recv may return only a part."""
    data = bytearray()
    while len(data) < n:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ProtocolError("timeout")
        sock.settimeout(remaining)
        try:
            chunk = sock.recv(n - len(data))
        except TimeoutError:
            raise ProtocolError("timeout") from None
        except OSError:
            raise ProtocolError("connection failed") from None
        if not chunk:
            raise ProtocolError("connection closed")
        data += chunk
    return bytes(data)


def recv_frame(sock: socket.socket, timeout: float = TIMEOUT_SECONDS) -> tuple[MsgType, bytes]:
    """Read exactly one frame from the socket.

    The timeout is for the whole frame, so a peer that sends one byte at a time
    cannot keep the round waiting. The length is checked before the body is
    read, so a bad peer cannot make us allocate a huge buffer. The socket gets
    its old timeout back, so a later send is not cut short by what was left here.
    """
    deadline = time.monotonic() + timeout
    old_timeout = sock.gettimeout()
    try:
        (length,) = LENGTH.unpack(_recv_exact(sock, LENGTH.size, deadline))
        _check_length(length)
        payload = _recv_exact(sock, length, deadline)
    finally:
        sock.settimeout(old_timeout)
    return _split_payload(payload)


def pack_round(round_no: int) -> bytes:
    """Encode a round number as 8 bytes."""
    if not 0 <= round_no < 2**64:
        raise ValueError("round number out of range")
    return round_no.to_bytes(8, "big")


def pack_id(client_id: int) -> bytes:
    """Encode a client id as 1 byte (0 stands for the server in ABORT)."""
    if not 0 <= client_id <= 255:
        raise ValueError("client id out of range")
    return client_id.to_bytes(1, "big")


def vector_to_bytes(v: np.ndarray) -> bytes:
    """Encode a uint32 vector as 4 big-endian bytes per element."""
    if v.dtype != np.uint32:
        raise ValueError("vector must be uint32")
    return v.astype(">u4").tobytes()


def bytes_to_vector(data: bytes, length: int) -> np.ndarray:
    """Decode exactly `length` big-endian values into a new native uint32 array."""
    if len(data) != 4 * length:
        raise ProtocolError("vector has the wrong length")
    return np.frombuffer(data, dtype=">u4").astype(np.uint32)
