import asyncio
import secrets
import struct
import tempfile
from pathlib import Path

import pytest

from overlay.config import Config
from overlay.node import Node
from overlay.framing import (
    Frame,
    FrameError,
    PROTOCOL_VERSION,
    MAX_FRAME_PAYLOAD,
    MSG_PING,
    MSG_PONG,
    MSG_ERROR,
    read_frame,
    write_frame,
)
from overlay.messages import PingPayload


def _cfg(state_dir, port, bootstrap=None) -> Config:
    return Config(
        state_dir=state_dir,
        listen_host="127.0.0.1",
        listen_port=port,
        bootstrap_peers=bootstrap or [],
        require_secure_channel=False,
    )


def _valid_ping_payload() -> bytes:
    return PingPayload(
        node_id=b"\x01" * 32,
        public_key=b"\x02" * 32,
    ).to_cbor()


@pytest.fixture
async def two_nodes():
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        n1 = Node(_cfg(base / "n1", 17101))
        n2 = Node(_cfg(base / "n2", 17102))
        await n1.start()
        await n2.start()
        try:
            yield n1, n2
        finally:
            await n1.stop()
            await n2.stop()


async def test_ping_pong_between_two_nodes(two_nodes):
    n1, n2 = two_nodes

    pong = await n2.transport.send_ping("127.0.0.1", 17101, timeout=5.0)

    assert pong.node_id == n1.identity.node_id
    assert pong.public_key == n1.identity.public_key_bytes

    assert n1.identity.verify_peer(pong.public_key, pong.node_id)


async def test_request_id_is_echoed(two_nodes):
    _, _ = two_nodes

    reader, writer = await asyncio.open_connection("127.0.0.1", 17101)
    try:
        req_id = b"\xab" * 16
        frame = Frame(PROTOCOL_VERSION, MSG_PING, 0, req_id, _valid_ping_payload())
        await write_frame(writer, frame)

        resp = await asyncio.wait_for(read_frame(reader), timeout=5.0)
        assert resp is not None
        assert resp.msg_type == MSG_PONG
        assert resp.request_id == req_id
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


async def test_bootstrap_send_ping(two_nodes):
    n1, n2 = two_nodes

    n2.config.bootstrap_peers = [{"host": "127.0.0.1", "port": 17101}]
    await n2.bootstrap()


async def test_identity_persists_across_restart():
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        n1 = Node(_cfg(base / "n1", 17201))
        await n1.start()
        node_id_first = n1.identity.node_id
        await n1.stop()

        n2 = Node(_cfg(base / "n1", 17201))
        await n2.start()
        node_id_second = n2.identity.node_id
        await n2.stop()

        assert node_id_first == node_id_second


async def test_unknown_message_type_returns_error(two_nodes):
    _, _ = two_nodes

    reader, writer = await asyncio.open_connection("127.0.0.1", 17101)
    try:
        req_id = b"\xcd" * 16
        bad = Frame(PROTOCOL_VERSION, 0x55, 0, req_id, b"")
        await write_frame(writer, bad)

        resp = await asyncio.wait_for(read_frame(reader), timeout=5.0)
        assert resp is not None
        assert resp.msg_type == MSG_ERROR
        assert resp.request_id == req_id
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


async def test_malformed_ping_payload_returns_error(two_nodes):
    _, _ = two_nodes

    reader, writer = await asyncio.open_connection("127.0.0.1", 17101)
    try:
        req_id = b"\xef" * 16

        bad = Frame(PROTOCOL_VERSION, MSG_PING, 0, req_id, b"\xa0")
        await write_frame(writer, bad)

        resp = await asyncio.wait_for(read_frame(reader), timeout=5.0)
        assert resp is not None
        assert resp.msg_type == MSG_ERROR
        assert resp.request_id == req_id
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


async def test_bad_version_rejected(two_nodes):
    _, _ = two_nodes

    reader, writer = await asyncio.open_connection("127.0.0.1", 17101)
    try:
        header = struct.pack("!BBH16sI", 99, MSG_PING, 0, b"\x00" * 16, 0)
        writer.write(header)
        await writer.drain()

        data = await asyncio.wait_for(reader.read(1), timeout=2.0)
        assert data == b""
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


async def test_oversize_payload_rejected(two_nodes):
    _, _ = two_nodes

    reader, writer = await asyncio.open_connection("127.0.0.1", 17101)
    try:
        header = struct.pack(
            "!BBH16sI",
            PROTOCOL_VERSION,
            MSG_PING,
            0,
            b"\x00" * 16,
            MAX_FRAME_PAYLOAD + 1,
        )
        writer.write(header)
        await writer.drain()

        data = await asyncio.wait_for(reader.read(1), timeout=2.0)
        assert data == b""
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


async def test_eof_inside_payload(two_nodes):
    n1, n2 = two_nodes

    reader, writer = await asyncio.open_connection("127.0.0.1", 17101)
    try:
        header = struct.pack(
            "!BBH16sI", PROTOCOL_VERSION, MSG_PING, 0, b"\x00" * 16, 100
        )
        writer.write(header + b"short")
        await writer.drain()
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass

    pong = await n2.transport.send_ping("127.0.0.1", 17101, timeout=5.0)
    assert pong.node_id == n1.identity.node_id


async def test_no_frame_boundary_violation(two_nodes):
    _, _ = two_nodes

    reader, writer = await asyncio.open_connection("127.0.0.1", 17101)
    try:
        sent_request_ids: list[bytes] = []
        for i in range(100):
            req_id = secrets.token_bytes(16)

            frame = Frame(
                PROTOCOL_VERSION,
                MSG_PING,
                flags=i & 0xFFFF,
                request_id=req_id,
                payload=_valid_ping_payload(),
            )
            await write_frame(writer, frame)
            sent_request_ids.append(req_id)

        for i in range(100):
            resp = await asyncio.wait_for(read_frame(reader), timeout=5.0)
            assert resp is not None, f"connection closed at frame {i}"
            assert resp.msg_type == MSG_PONG
            assert resp.request_id == sent_request_ids[i], (
                f"frame boundary violated at {i}"
            )
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
