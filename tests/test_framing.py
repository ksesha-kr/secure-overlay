import asyncio
import pytest
from overlay.framing import (
    Frame,
    HEADER_SIZE,
    PROTOCOL_VERSION,
    MAX_FRAME_PAYLOAD,
    FrameError,
    read_frame,
    write_frame,
    MSG_PING,
)


def test_frame_roundtrip():
    f = Frame(PROTOCOL_VERSION, MSG_PING, 0, b"\x00" * 16, b"hello")
    raw = f.encode()
    assert len(raw) == HEADER_SIZE + 5
    v, t, fl, rid, plen = Frame.decode_header(raw[:HEADER_SIZE])
    assert (v, t, fl, rid, plen) == (PROTOCOL_VERSION, MSG_PING, 0, b"\x00" * 16, 5)


def test_frame_oversize_payload():
    f = Frame(
        PROTOCOL_VERSION, MSG_PING, 0, b"\x00" * 16, b"x" * (MAX_FRAME_PAYLOAD + 1)
    )
    with pytest.raises(FrameError):
        f.encode()


@pytest.mark.asyncio
async def test_read_partial_header():
    f = Frame(PROTOCOL_VERSION, MSG_PING, 0, b"\x01" * 16, b"data")
    raw = f.encode()

    reader = asyncio.StreamReader()

    for i in range(0, len(raw), 5):
        reader.feed_data(raw[i : i + 5])
    reader.feed_eof()

    got = await read_frame(reader)
    assert got is not None
    assert got.payload == b"data"


@pytest.mark.asyncio
async def test_read_two_frames_in_one_chunk():
    f1 = Frame(PROTOCOL_VERSION, MSG_PING, 0, b"\x01" * 16, b"a")
    f2 = Frame(PROTOCOL_VERSION, MSG_PING, 0, b"\x02" * 16, b"b")
    reader = asyncio.StreamReader()
    reader.feed_data(f1.encode() + f2.encode())
    reader.feed_eof()

    g1 = await read_frame(reader)
    g2 = await read_frame(reader)
    assert g1.payload == b"a"
    assert g2.payload == b"b"


@pytest.mark.asyncio
async def test_oversize_rejected_before_alloc():
    import struct

    header = struct.pack(
        "!BBH16sI", PROTOCOL_VERSION, MSG_PING, 0, b"\x00" * 16, MAX_FRAME_PAYLOAD + 1
    )
    reader = asyncio.StreamReader()
    reader.feed_data(header)
    reader.feed_eof()

    with pytest.raises(FrameError, match="exceeds max"):
        await read_frame(reader)
