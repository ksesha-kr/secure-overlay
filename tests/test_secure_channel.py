import asyncio
import tempfile
from pathlib import Path

import pytest

from overlay.identity import Identity
from overlay.secure_channel import SecureChannel
from overlay.crypto.ake import AKEError
from overlay.framing import (
    Frame,
    PROTOCOL_VERSION,
    MSG_PING,
    read_frame,
    write_frame,
)


async def _pair():
    with tempfile.TemporaryDirectory() as tmp_i, tempfile.TemporaryDirectory() as tmp_r:
        id_i = Identity.load_or_create(Path(tmp_i))
        id_r = Identity.load_or_create(Path(tmp_r))
        server_done = asyncio.Event()
        server_channel: dict = {}
        server_reader_holder: dict = {}

        async def handler(reader, writer):
            try:
                ch = await SecureChannel.accept(reader, writer, id_r)
                server_channel["ch"] = ch

                msg = await ch.recv()
                await ch.send(
                    Frame(
                        PROTOCOL_VERSION,
                        MSG_PING,
                        0,
                        msg.request_id,
                        msg.payload,
                    )
                )
            except Exception as e:
                server_channel["err"] = e
            finally:
                server_done.set()
                writer.close()

        server = await asyncio.start_server(handler, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]

        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            client = await SecureChannel.connect(reader, writer, id_i)
            yield client, server_channel, server_done, id_i, id_r
        finally:
            server.close()
            await server.wait_closed()


async def test_secure_roundtrip():
    async for client, server_channel, server_done, id_i, id_r in _pair():
        inner = Frame(PROTOCOL_VERSION, MSG_PING, 0, b"\xaa" * 16, b"hi")
        await client.send(inner)
        resp = await asyncio.wait_for(client.recv(), timeout=3.0)
        assert resp is not None
        assert resp.payload == b"hi"
        assert resp.request_id == b"\xaa" * 16
        await asyncio.wait_for(server_done.wait(), timeout=3.0)
        assert client.peer_node_id == id_r.node_id
        assert server_channel["ch"].peer_node_id == id_i.node_id
        break


async def test_secure_rejects_plaintext_ping():
    with tempfile.TemporaryDirectory() as tmp:
        id_r = Identity.load_or_create(Path(tmp))
        done = asyncio.Event()

        async def handler(reader, writer):
            try:
                await SecureChannel.accept(reader, writer, id_r)
            except AKEError:
                pass
            finally:
                done.set()
                writer.close()

        server = await asyncio.start_server(handler, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            await write_frame(
                writer, Frame(PROTOCOL_VERSION, MSG_PING, 0, b"\x00" * 16, b"")
            )
            await asyncio.wait_for(done.wait(), timeout=3.0)
        finally:
            writer.close()
            server.close()
            await server.wait_closed()
