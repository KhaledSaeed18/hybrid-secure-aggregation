"""Tests of the framing on the wire (design specification, section 4)."""

import inspect
import socket
import struct
import threading
import time

import numpy as np
import pytest

from secagg import params, wire
from secagg.errors import ProtocolError
from secagg.wire import (MsgType, bytes_to_vector, pack_frame, pack_id, pack_round, recv_frame,
                         send_frame, unpack_frame, vector_to_bytes)

MAX = 16 * 1024 * 1024
SHORT = 0.2


@pytest.fixture
def pair():
    """Two connected sockets, closed after the test."""
    left, right = socket.socketpair()
    left.settimeout(5)
    yield left, right
    left.close()
    right.close()


def header(length):
    """The 4-byte length field."""
    return struct.pack(">I", length)


def test_message_types_have_the_numbers_of_the_table():
    """Section 4: type bytes 0 to 9, and section 12b: 10 to 15."""
    names = ["HELLO", "ROUND_START", "KEY_ADVERT", "KEY_LIST", "ROUND_MSG", "FINGERPRINT",
             "FINGERPRINT_LIST", "MASKED_UPDATE", "RESULT", "ABORT", "SHARES", "SHARE_LIST",
             "SURVIVORS", "SURVIVOR_SIG", "UNMASK_REQUEST", "UNMASK_SHARES"]
    assert [(t.name, int(t)) for t in MsgType] == [(name, i) for i, name in enumerate(names)]


def test_frame_is_length_then_type_then_body():
    """Section 4: the length counts the type byte and the body."""
    assert pack_frame(MsgType.KEY_ADVERT, b"abc") == b"\x00\x00\x00\x04\x02abc"


@pytest.mark.parametrize("msg_type", list(MsgType))
def test_every_message_type_survives_pack_and_unpack(msg_type):
    """Section 4: framing round trip."""
    got_type, got_body = unpack_frame(pack_frame(msg_type, b"body"))
    assert got_type is msg_type
    assert got_body == b"body"


def test_a_frame_with_an_empty_body_is_allowed():
    """Section 4: the smallest length is 1, the type byte alone."""
    assert pack_frame(MsgType.HELLO, b"") == b"\x00\x00\x00\x01\x00"
    assert unpack_frame(b"\x00\x00\x00\x01\x00") == (MsgType.HELLO, b"")


def test_a_frame_of_exactly_the_maximum_size_is_allowed():
    """Section 4: at most 16 MiB, counting type byte and body."""
    frame = pack_frame(MsgType.RESULT, bytes(MAX - 1))
    assert frame[:4] == header(MAX)
    assert len(unpack_frame(frame)[1]) == MAX - 1


def test_pack_refuses_a_frame_above_the_maximum_size():
    """Section 4: at most 16 MiB."""
    with pytest.raises(ValueError):
        pack_frame(MsgType.RESULT, bytes(MAX))


@pytest.mark.parametrize("frame", [
    b"",
    b"\x00\x00\x00",
    header(0),
    header(0) + b"\x00",
    header(5) + b"\x00abc",
    header(3) + b"\x00abc",
    header(2) + b"\x10x",
    header(2) + b"\xffx",
], ids=["empty", "short-header", "length-0", "length-0-with-type", "length-too-large",
        "length-too-small", "type-16", "type-255"])
def test_unpack_rejects_a_malformed_frame(frame):
    """Section 4: the length must match and the type must be known."""
    with pytest.raises(ProtocolError):
        unpack_frame(frame)


def test_unpack_rejects_a_frame_above_the_maximum_size():
    """Section 4: at most 16 MiB, even when the length field is truthful."""
    with pytest.raises(ProtocolError):
        unpack_frame(header(MAX + 1) + bytes([8]) + bytes(MAX))


def test_send_frame_writes_exactly_the_packed_bytes(pair):
    """Section 4: what goes on the wire."""
    left, right = pair
    send_frame(left, MsgType.ROUND_START, pack_round(3))
    left.close()
    received = b""
    while chunk := right.recv(100):
        received += chunk
    assert received == b"\x00\x00\x00\x09\x01" + bytes(7) + b"\x03"


@pytest.mark.parametrize("msg_type", list(MsgType))
def test_every_message_type_travels_over_a_socket(pair, msg_type):
    """Section 4: send and receive one frame."""
    left, right = pair
    send_frame(left, msg_type, b"hello")
    assert recv_frame(right, timeout=2) == (msg_type, b"hello")


def test_a_large_frame_travels_over_a_socket(pair):
    """Section 4: a body of the size of a round message."""
    left, right = pair
    body = np.random.default_rng(1).bytes(203_656)
    sender = threading.Thread(target=send_frame, args=(left, MsgType.ROUND_MSG, body))
    sender.start()
    got = recv_frame(right, timeout=5)
    sender.join()
    assert got == (MsgType.ROUND_MSG, body)


def test_a_frame_sent_in_small_pieces_is_put_together(pair):
    """Section 4: partial reads, also inside the length field."""
    left, right = pair
    body = bytes(range(200))
    frame = header(1 + len(body)) + bytes([4]) + body

    def send_slowly():
        for start in range(0, len(frame), 3):
            left.sendall(frame[start:start + 3])
            time.sleep(0.001)

    sender = threading.Thread(target=send_slowly)
    sender.start()
    got = recv_frame(right, timeout=5)
    sender.join()
    assert got == (MsgType.ROUND_MSG, body)


def test_two_frames_sent_back_to_back_are_received_one_at_a_time(pair):
    """Section 4: one call takes one frame and no byte of the next."""
    left, right = pair
    left.sendall(pack_frame(MsgType.HELLO, b"\x01") + pack_frame(MsgType.ABORT, b"second"))
    assert recv_frame(right, timeout=2) == (MsgType.HELLO, b"\x01")
    assert recv_frame(right, timeout=2) == (MsgType.ABORT, b"second")


@pytest.mark.parametrize("partial", [
    b"",
    b"\x00\x00",
    header(10),
    header(10) + b"\x00abc",
], ids=["before-a-frame", "in-the-length", "after-the-length", "in-the-body"])
def test_a_closed_connection_is_rejected(pair, partial):
    """Section 13: a connection that ends before a whole frame."""
    left, right = pair
    left.sendall(partial)
    left.close()
    with pytest.raises(ProtocolError):
        recv_frame(right, timeout=2)


@pytest.mark.parametrize("partial", [b"", b"\x00\x00", header(10) + b"\x00abc"],
                         ids=["nothing-sent", "in-the-length", "in-the-body"])
def test_a_missing_frame_times_out(pair, partial):
    """Sections 2 and 13: a message that does not arrive stops the round."""
    left, right = pair
    left.sendall(partial)
    with pytest.raises(ProtocolError):
        recv_frame(right, timeout=SHORT)


@pytest.mark.parametrize("length", [0, MAX + 1, 2**32 - 1])
def test_a_bad_length_field_is_rejected_without_waiting_for_the_body(pair, length):
    """Section 4: the length is checked before the body is read."""
    left, right = pair
    left.sendall(header(length))
    started = time.monotonic()
    with pytest.raises(ProtocolError):
        recv_frame(right, timeout=3)
    assert time.monotonic() - started < 1.5


@pytest.mark.parametrize("type_byte", [16, 128, 255])
def test_an_unknown_type_byte_from_a_socket_is_rejected(pair, type_byte):
    """Section 4: only the types of the table exist."""
    left, right = pair
    left.sendall(header(2) + bytes([type_byte]) + b"x")
    with pytest.raises(ProtocolError):
        recv_frame(right, timeout=2)


@pytest.mark.parametrize("value", [0, 1, 258, 2**64 - 1])
def test_round_number_is_packed_as_8_bytes_big_endian(value):
    """DS-12: a round number is always 8 bytes."""
    assert pack_round(value) == value.to_bytes(8, "big")


@pytest.mark.parametrize("value", [-1, 2**64])
def test_round_number_out_of_range_is_rejected(value):
    """DS-12: unsigned 8-byte range."""
    with pytest.raises(ValueError):
        pack_round(value)


@pytest.mark.parametrize("value", [0, 1, 5, 255])
def test_client_id_is_packed_as_one_byte(value):
    """DS-12: a client id is 1 byte."""
    assert pack_id(value) == bytes([value])


@pytest.mark.parametrize("value", [-1, 256])
def test_client_id_out_of_range_is_rejected(value):
    """DS-12: unsigned 1-byte range."""
    with pytest.raises(ValueError):
        pack_id(value)


def test_vector_elements_are_written_as_4_bytes_big_endian():
    """DS-12: every integer is unsigned big-endian."""
    v = np.array([1, 0x01020304, 2**32 - 1], dtype=np.uint32)
    assert vector_to_bytes(v) == bytes.fromhex("00000001" "01020304" "ffffffff")


@pytest.mark.parametrize("dtype", [np.int32, np.int64, np.uint64, np.float64])
def test_vector_to_bytes_rejects_a_wrong_dtype(dtype):
    """Section 4: the values of an update are 4-byte unsigned integers."""
    with pytest.raises(ValueError):
        vector_to_bytes(np.zeros(3, dtype=dtype))


def test_vector_survives_a_round_trip_as_a_native_writable_copy():
    """Section 4: D values of 4 bytes."""
    v = np.random.default_rng(2).integers(0, 2**32, 25_450, dtype=np.uint32)
    data = vector_to_bytes(v)
    assert len(data) == 4 * 25_450
    got = bytes_to_vector(data, 25_450)
    assert got.dtype == np.uint32
    assert got.dtype.isnative
    assert got.flags.writeable
    assert np.array_equal(got, v)


@pytest.mark.parametrize("size", [0, 7, 11, 13, 16])
def test_bytes_of_the_wrong_length_are_rejected(size):
    """Section 4: exactly 4 bytes for each element."""
    with pytest.raises(ProtocolError):
        bytes_to_vector(bytes(size), 3)


# --- time limits and socket state


@pytest.mark.parametrize("function", [recv_frame, send_frame])
def test_the_default_timeout_is_the_constant_of_10_seconds(function):
    """Section 2: 10 s for each expected message."""
    assert params.TIMEOUT_SECONDS == 10.0
    default = inspect.signature(function).parameters["timeout"].default
    assert default == params.TIMEOUT_SECONDS


def test_without_a_timeout_the_first_byte_may_arrive_late(pair, monkeypatch):
    """Section 2: there is no timeout while a client waits for ROUND_START."""
    left, right = pair
    monkeypatch.setattr(wire, "TIMEOUT_SECONDS", 0.2)
    sender = threading.Timer(0.5, left.sendall, args=(pack_frame(MsgType.ROUND_START, b"r"),))
    sender.start()
    got = recv_frame(right, None)
    sender.join()
    assert got == (MsgType.ROUND_START, b"r")


def test_without_a_timeout_the_rest_of_a_started_frame_must_still_arrive(pair, monkeypatch):
    """Section 2: only the wait for a message to start is unlimited."""
    left, right = pair
    monkeypatch.setattr(wire, "TIMEOUT_SECONDS", 0.3)
    left.sendall(pack_frame(MsgType.ROUND_START, b"r")[:2])
    # ends the test after 3 s if the receiver would wait for ever
    safety = threading.Timer(3, left.shutdown, args=(socket.SHUT_WR,))
    safety.start()
    started = time.monotonic()
    with pytest.raises(ProtocolError):
        recv_frame(right, None)
    elapsed = time.monotonic() - started
    safety.cancel()
    safety.join()
    assert elapsed < 1.5


def test_a_frame_that_drips_in_byte_by_byte_hits_one_deadline(pair):
    """Section 2: the timeout is for the whole message, not for each byte."""
    left, right = pair
    frame = pack_frame(MsgType.HELLO, bytes(35))
    assert len(frame) == 40
    stop = threading.Event()

    def drip():
        for position in range(len(frame)):
            if stop.wait(0.1):
                return
            left.sendall(frame[position:position + 1])

    sender = threading.Thread(target=drip)
    sender.start()
    started = time.monotonic()
    try:
        with pytest.raises(ProtocolError):
            recv_frame(right, timeout=0.4)
        assert time.monotonic() - started < 1.5
    finally:
        stop.set()
        sender.join()


def test_sending_to_a_closed_peer_is_a_protocol_error(pair):
    """Section 6: a broken connection aborts the round."""
    left, right = pair
    right.close()
    with pytest.raises(ProtocolError):
        send_frame(left, MsgType.ABORT, b"first")
        send_frame(left, MsgType.ABORT, b"second")


def test_sending_to_a_peer_that_never_reads_times_out_and_restores_the_socket(pair):
    """Section 2: a message that cannot be delivered in time stops the round."""
    left, _ = pair
    left.settimeout(5.0)
    started = time.monotonic()
    with pytest.raises(ProtocolError):
        send_frame(left, MsgType.ROUND_MSG, bytes(8 * 1024 * 1024), timeout=0.3)
    assert time.monotonic() - started < 2.0
    assert left.gettimeout() == 5.0


def test_receiving_restores_the_previous_timeout_of_the_socket(pair):
    """Section 4: a call leaves the socket settings as it found them."""
    left, right = pair
    right.settimeout(5.0)
    send_frame(left, MsgType.HELLO, b"\x01")
    recv_frame(right, timeout=1)
    assert right.gettimeout() == 5.0
    with pytest.raises(ProtocolError):
        recv_frame(right, timeout=SHORT)
    assert right.gettimeout() == 5.0


def test_pack_frame_refuses_an_unknown_message_type():
    """Section 4: only the types of the table exist."""
    with pytest.raises(ValueError):
        pack_frame(200, b"")
