"""Byte-stream robustness of the framing against a hostile peer (wire.recv_frame, send_frame).

test_net.py drives whole rounds over real sockets and checks the connection-level defences
(no HELLO, a bad HELLO, a repeated id, the cap on silent connections). This file goes one
layer down, to the bytes on the socket. The peer is the malicious server, so it may send a
length field that lies, half a frame and then nothing, a frame one byte at a time, or a
frame that claims to be enormous. For every one of these `recv_frame` must end in a
`ProtocolError` within its time limit: never another kind of exception, never a wait that
does not end, and never a buffer the size of the claimed length.

The sockets are a `socket.socketpair()`: two connected endpoints in the process. We write
raw bytes to one end and call the framing on the other, so the input is exactly the bytes a
hostile peer could put on the wire. A short timeout keeps the stall tests quick.
"""
import socket
import struct
import threading
import time

import contextlib
import pytest

from secagg import wire
from secagg.errors import ProtocolError
from secagg.wire import LENGTH, MAX_FRAME_BYTES, MsgType, pack_frame, recv_frame, send_frame

FORBIDDEN = (IndexError, struct.error, OverflowError, MemoryError, TypeError, OSError)


@pytest.fixture
def pair():
    """Two connected sockets: `peer` is the hostile side, `victim` is read or written here."""
    peer, victim = socket.socketpair()
    try:
        yield peer, victim
    finally:
        for sock in (peer, victim):
            with contextlib.suppress(OSError):
                sock.close()


def recv_must_fail(victim, timeout, within):
    """recv_frame(victim) must raise ProtocolError, nothing else, and return under `within`."""
    start = time.monotonic()
    try:
        recv_frame(victim, timeout)
    except ProtocolError:
        pass
    except FORBIDDEN as error:  # pragma: no cover - this firing is the finding
        raise AssertionError(f"recv_frame raised {type(error).__name__}, not ProtocolError")
    else:  # pragma: no cover
        raise AssertionError("recv_frame returned a frame from hostile bytes")
    spent = time.monotonic() - start
    assert spent < within, f"recv_frame took {spent:.2f}s, over the {within}s bound"


# --------------------------------------------------------------- a length field that lies

def test_an_oversized_length_is_rejected_without_reading_a_body(pair):
    """The prefix claims more than the maximum. recv_frame must reject it at once, not try
    to read that many bytes (which would hang, since only four bytes were sent)."""
    peer, victim = pair
    peer.sendall(struct.pack(">I", MAX_FRAME_BYTES + 1))
    recv_must_fail(victim, timeout=5, within=1.0)   # fast: it never waits for a body


def test_a_zero_length_is_rejected(pair):
    peer, victim = pair
    peer.sendall(struct.pack(">I", 0))
    recv_must_fail(victim, timeout=5, within=1.0)


def test_the_largest_allowed_length_then_silence_times_out_without_a_huge_buffer(pair):
    """A length of 16 MiB is inside the bound, so the body is read; but only a few bytes
    arrive and then nothing. recv_frame must time out, having kept only what arrived."""
    peer, victim = pair
    peer.sendall(struct.pack(">I", MAX_FRAME_BYTES) + b"\x04" + b"a few bytes")
    recv_must_fail(victim, timeout=0.3, within=1.0)


# --------------------------------------------------------------- half a frame, then nothing

def test_a_truncated_body_then_close_is_a_clean_error(pair):
    peer, victim = pair
    peer.sendall(pack_frame(MsgType.RESULT, b"x" * 50)[:-10])  # ten body bytes short
    peer.close()
    recv_must_fail(victim, timeout=5, within=1.0)


def test_a_prefix_then_a_stall_times_out(pair):
    peer, victim = pair
    peer.sendall(struct.pack(">I", 100) + b"\x08" + b"partial")  # promises 100, sends 8
    recv_must_fail(victim, timeout=0.3, within=1.0)             # must not hang


def test_an_immediate_close_is_a_clean_error(pair):
    peer, victim = pair
    peer.close()
    recv_must_fail(victim, timeout=5, within=1.0)


def test_one_prefix_byte_then_a_stall_times_out(pair):
    """Only part of the four-byte length prefix arrives. The first-byte wait is bounded too."""
    peer, victim = pair
    peer.sendall(b"\x00\x00")
    recv_must_fail(victim, timeout=0.3, within=1.0)


# --------------------------------------------------------------- an unknown type

def test_an_unknown_message_type_is_rejected(pair):
    peer, victim = pair
    peer.sendall(struct.pack(">I", 1) + bytes([200]))   # length 1: just a type byte, 200
    recv_must_fail(victim, timeout=5, within=1.0)


# --------------------------------------------------------------- a frame split into pieces

def test_a_frame_delivered_one_byte_at_a_time_is_reassembled(pair):
    """A slow but honest sender, within the time limit, must be read correctly: the framing
    may not assume a whole frame arrives in one recv."""
    peer, victim = pair
    frame = pack_frame(MsgType.FINGERPRINT, b"abcdefghij")

    def drip():
        for byte in frame:
            peer.sendall(bytes([byte]))
            time.sleep(0.002)

    writer = threading.Thread(target=drip, daemon=True)
    writer.start()
    assert recv_frame(victim, timeout=5) == (MsgType.FINGERPRINT, b"abcdefghij")
    writer.join(timeout=5)


def test_two_frames_in_one_write_are_read_one_at_a_time(pair):
    """Several frames may arrive in a single recv. recv_frame reads exactly one and leaves
    the rest for the next call."""
    peer, victim = pair
    peer.sendall(pack_frame(MsgType.ABORT, b"12345") + pack_frame(MsgType.HELLO, b"\x01"))
    assert recv_frame(victim, timeout=5) == (MsgType.ABORT, b"12345")
    assert recv_frame(victim, timeout=5) == (MsgType.HELLO, b"\x01")


# --------------------------------------------------------------- send_frame to a dead reader

def test_send_frame_to_a_peer_that_never_reads_times_out(pair):
    """A peer that stops reading fills the socket buffer. send_frame must give up at its
    time limit with a ProtocolError, not block for ever."""
    peer, victim = pair
    body = b"z" * (4 * 1024 * 1024)       # larger than the socket buffers, within the max
    start = time.monotonic()
    with pytest.raises(ProtocolError):
        send_frame(victim, MsgType.ROUND_MSG, body, timeout=0.3)
    assert time.monotonic() - start < 2.0   # it did not hang on the dead reader


def test_send_frame_restores_the_socket_timeout(pair):
    """After a send the socket keeps the timeout it had, so later reads are not cut short."""
    peer, victim = pair
    victim.settimeout(12.5)
    send_frame(victim, MsgType.HELLO, b"\x01", timeout=0.3)
    assert victim.gettimeout() == 12.5
