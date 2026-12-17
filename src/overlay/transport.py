import cbor2
import asyncio
import logging
import secrets
from .identity import compute_node_id

from .framing import (
    Frame,
    FrameError,
    HEADER_SIZE,
    read_frame,
    write_frame,
    PROTOCOL_VERSION,
    MSG_PING,
    MSG_PONG,
    MSG_ERROR,
    MSG_FIND_NODE_REQUEST,
    MSG_FIND_NODE_RESPONSE,
    MSG_STORE_REQUEST,
    MSG_STORE_RESPONSE,
    MSG_FIND_VALUE_REQUEST,
    MSG_FIND_VALUE_RESPONSE,
    MSG_HELLO_INIT,
    MSG_HELLO_RESP,
    MSG_HELLO_CONFIRM,
    MSG_SECURE_DATA,
    MSG_TUNNEL_BUILD,
    MSG_TUNNEL_BUILD_OK,
    MSG_TUNNEL_BUILD_FAIL,
    MSG_TUNNEL_DATA,
    MSG_TUNNEL_ACK,
    MSG_TUNNEL_CLOSE,
    MSG_APP_MESSAGE,
    MSG_APP_ACK,
)

from .messages import (
    PingPayload,
    PongPayload,
    ErrorPayload,
    FindNodeRequest,
    FindNodeResponse,
    ContactPayload,
    StoreRequest,
    StoreResponse,
    FindValueRequest,
    FindValueResponse,
    TunnelBuildRequest,
    TunnelBuildOk,
    TunnelBuildFail,
    TunnelData,
    TunnelAck,
    TunnelClose,
    AppMessage,
    AppAck,
)
from .kbucket import Contact
from .records import NodeRecord, RecordError
from .storage import RecordStorage
from .secure_channel import SecureChannel
from .crypto.ake import AKEError

log = logging.getLogger("overlay.transport")


class Transport:
    def __init__(
        self,
        identity,
        listen_host: str,
        listen_port: int,
        routing_table=None,
        storage: RecordStorage | None = None,
        k: int = 4,
        advertised_host: str | None = None,
        advertised_port: int | None = None,
        require_secure_channel: bool = True,
        tunnel_manager=None,
    ):
        self.identity = identity
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.routing_table = routing_table
        self.storage = storage
        self.k = k

        self.advertised_host = advertised_host or listen_host
        self.advertised_port = advertised_port or listen_port

        self.require_secure_channel = require_secure_channel
        self.tunnel_manager = tunnel_manager
        self._server: asyncio.Server | None = None

    async def start(self):
        self._server = await asyncio.start_server(
            self._handle_connection, self.listen_host, self.listen_port
        )
        log.info("listening on %s:%d", self.listen_host, self.listen_port)

    async def stop(self):
        if self._server:
            self._server.close()
            await self._server.wait_closed()

    async def _handle_connection(self, reader, writer):
        peer = writer.get_extra_info("peername")
        channel: SecureChannel | None = None
        try:
            if self.require_secure_channel:
                channel = await SecureChannel.accept(reader, writer, self.identity)
                log.info(
                    "incoming secure session from %s peer=%s",
                    peer,
                    channel.peer_node_id.hex()[:16],
                )
                while True:
                    inner = await channel.recv()
                    if inner is None:
                        break
                    await self._dispatch(inner, channel)
            else:
                while True:
                    frame = await read_frame(reader)
                    if frame is None:
                        break
                    await self._dispatch(frame, writer)
        except AKEError as exc:
            log.warning("AKE error from %s: %s", peer, exc)
        except FrameError as exc:
            log.warning("frame error from %s: %s", peer, exc)
        except Exception:
            log.exception("connection error")
        finally:
            if channel is not None:
                channel.close()
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def _dispatch(self, frame: Frame, channel_or_writer):

        async def reply(out_frame: Frame):
            if isinstance(channel_or_writer, SecureChannel):
                await channel_or_writer.send(out_frame)
            else:
                await write_frame(channel_or_writer, out_frame)

        try:
            if frame.msg_type == MSG_PING:
                p = PingPayload.from_cbor(frame.payload)
                resp = PongPayload(
                    node_id=self.identity.node_id,
                    public_key=self.identity.public_key_bytes,
                )
                await reply(
                    Frame(
                        PROTOCOL_VERSION,
                        MSG_PONG,
                        0,
                        frame.request_id,
                        resp.to_cbor(),
                    )
                )

            elif frame.msg_type == MSG_PONG:
                PongPayload.from_cbor(frame.payload)

            elif frame.msg_type == MSG_FIND_NODE_REQUEST:
                req = FindNodeRequest.from_cbor(frame.payload)
                if compute_node_id(req.sender_public_key) != req.sender_node_id or (
                    isinstance(channel_or_writer, SecureChannel)
                    and channel_or_writer.peer_node_id != req.sender_node_id
                ):
                    raise FrameError("sender identity mismatch")
                sender = Contact(
                    node_id=req.sender_node_id,
                    host=req.sender_host,
                    port=req.sender_port,
                    public_key=req.sender_public_key,
                )
                if self.routing_table is not None:
                    await self.routing_table.add_contact(sender, self._ping_check)
                closest = (
                    self.routing_table.closest(req.target_id, self.k)
                    if self.routing_table
                    else []
                )
                resp = FindNodeResponse(
                    target_id=req.target_id,
                    contacts=[
                        ContactPayload(
                            node_id=c.node_id,
                            host=c.host,
                            port=c.port,
                            public_key=c.public_key,
                        )
                        for c in closest
                    ],
                )
                await reply(
                    Frame(
                        PROTOCOL_VERSION,
                        MSG_FIND_NODE_RESPONSE,
                        0,
                        frame.request_id,
                        resp.to_cbor(),
                    )
                )

            elif frame.msg_type == MSG_FIND_NODE_RESPONSE:
                pass

            elif frame.msg_type == MSG_STORE_REQUEST:
                req = StoreRequest.from_cbor(frame.payload)
                if compute_node_id(req.sender_public_key) != req.sender_node_id or (
                    isinstance(channel_or_writer, SecureChannel)
                    and channel_or_writer.peer_node_id != req.sender_node_id
                ):
                    raise FrameError("sender identity mismatch")
                sender = Contact(
                    node_id=req.sender_node_id,
                    host=req.sender_host,
                    port=req.sender_port,
                    public_key=req.sender_public_key,
                )
                if self.routing_table is not None:
                    await self.routing_table.add_contact(sender, self._ping_check)
                accepted, reason = False, ""
                if self.storage is None:
                    reason = "storage disabled"
                else:
                    try:
                        rec = NodeRecord.from_cbor(req.record_cbor)
                        accepted = req.key in (
                            rec.node_key(),
                            rec.alias_key(),
                        ) and await self.storage.put(req.key, rec)
                        if not accepted:
                            reason = "rejected by validator"
                    except RecordError as exc:
                        reason = f"malformed: {exc}"
                await reply(
                    Frame(
                        PROTOCOL_VERSION,
                        MSG_STORE_RESPONSE,
                        0,
                        frame.request_id,
                        StoreResponse(req.key, accepted, reason).to_cbor(),
                    )
                )

            elif frame.msg_type == MSG_STORE_RESPONSE:
                pass

            elif frame.msg_type == MSG_FIND_VALUE_REQUEST:
                req = FindValueRequest.from_cbor(frame.payload)
                if compute_node_id(req.sender_public_key) != req.sender_node_id or (
                    isinstance(channel_or_writer, SecureChannel)
                    and channel_or_writer.peer_node_id != req.sender_node_id
                ):
                    raise FrameError("sender identity mismatch")
                sender = Contact(
                    node_id=req.sender_node_id,
                    host=req.sender_host,
                    port=req.sender_port,
                    public_key=req.sender_public_key,
                )
                if self.routing_table is not None:
                    await self.routing_table.add_contact(sender, self._ping_check)
                rec_cbor = None
                if self.storage is not None:
                    rec = await self.storage.get(req.key)
                    if rec is not None:
                        rec_cbor = rec.to_cbor()
                contacts: list[ContactPayload] = []
                if rec_cbor is None and self.routing_table is not None:
                    closest = self.routing_table.closest(req.key, self.k)
                    contacts = [
                        ContactPayload(
                            node_id=c.node_id,
                            host=c.host,
                            port=c.port,
                            public_key=c.public_key,
                        )
                        for c in closest
                    ]
                await reply(
                    Frame(
                        PROTOCOL_VERSION,
                        MSG_FIND_VALUE_RESPONSE,
                        0,
                        frame.request_id,
                        FindValueResponse(req.key, rec_cbor, contacts).to_cbor(),
                    )
                )

            elif frame.msg_type == MSG_FIND_VALUE_RESPONSE:
                pass

            elif frame.msg_type == MSG_TUNNEL_BUILD:
                req = TunnelBuildRequest.from_cbor(frame.payload)
                if self.tunnel_manager is not None:
                    await self.tunnel_manager.handle_tunnel_build(
                        req,
                        channel_or_writer,
                    )

            elif frame.msg_type == MSG_TUNNEL_DATA:
                data = TunnelData.from_cbor(frame.payload)
                if self.tunnel_manager is not None:
                    await self.tunnel_manager.handle_tunnel_data(
                        data,
                        channel_or_writer,
                    )

            elif frame.msg_type in (
                MSG_TUNNEL_BUILD_OK,
                MSG_TUNNEL_BUILD_FAIL,
                MSG_TUNNEL_ACK,
                MSG_TUNNEL_CLOSE,
                MSG_APP_MESSAGE,
                MSG_APP_ACK,
            ):
                pass

            elif frame.msg_type == MSG_ERROR:
                e = ErrorPayload.from_cbor(frame.payload)
                log.warning("ERROR %d: %s", e.code, e.message)

            else:
                await reply(
                    Frame(
                        PROTOCOL_VERSION,
                        MSG_ERROR,
                        0,
                        frame.request_id,
                        ErrorPayload(1, "unknown message type").to_cbor(),
                    )
                )

        except (
            KeyError,
            ValueError,
            TypeError,
            cbor2.CBORDecodeError,
        ) as exc:
            log.warning("malformed payload 0x%02x: %s", frame.msg_type, exc)
            await reply(
                Frame(
                    PROTOCOL_VERSION,
                    MSG_ERROR,
                    0,
                    frame.request_id,
                    ErrorPayload(2, f"malformed payload: {exc}").to_cbor(),
                )
            )

    async def send_find_node(self, contact, target_id, timeout=3.0):
        req_id = secrets.token_bytes(16)
        req = FindNodeRequest(
            target_id=target_id,
            sender_node_id=self.identity.node_id,
            sender_host=self.advertised_host,
            sender_port=self.advertised_port,
            sender_public_key=self.identity.public_key_bytes,
        )
        resp = await self._secure_call(
            contact.host,
            contact.port,
            Frame(PROTOCOL_VERSION, MSG_FIND_NODE_REQUEST, 0, req_id, req.to_cbor()),
            timeout,
            expected_id=contact.node_id,
        )
        if resp is None or resp.msg_type != MSG_FIND_NODE_RESPONSE:
            return None
        parsed = FindNodeResponse.from_cbor(resp.payload)
        return [
            Contact(
                node_id=c.node_id, host=c.host, port=c.port, public_key=c.public_key
            )
            for c in parsed.contacts
            if compute_node_id(c.public_key) == c.node_id
        ]

    async def _ping_check(self, contact: Contact) -> bool:
        try:
            pong = await self.send_ping(contact.host, contact.port, timeout=2.0)
            return pong.node_id == contact.node_id
        except Exception:
            return False

    async def send_ping(self, host, port, timeout=5.0):
        req_id = secrets.token_bytes(16)
        p = PingPayload(
            node_id=self.identity.node_id, public_key=self.identity.public_key_bytes
        )
        resp = await self._secure_call(
            host,
            port,
            Frame(PROTOCOL_VERSION, MSG_PING, 0, req_id, p.to_cbor()),
            timeout,
        )
        if resp is None or resp.msg_type != MSG_PONG:
            raise FrameError("no PONG")
        return PongPayload.from_cbor(resp.payload)

    async def send_store(self, contact, key, record, timeout=5.0):
        req_id = secrets.token_bytes(16)
        req = StoreRequest(
            key=key,
            record_cbor=record.to_cbor(),
            sender_node_id=self.identity.node_id,
            sender_host=self.advertised_host,
            sender_port=self.advertised_port,
            sender_public_key=self.identity.public_key_bytes,
        )
        resp = await self._secure_call(
            contact.host,
            contact.port,
            Frame(PROTOCOL_VERSION, MSG_STORE_REQUEST, 0, req_id, req.to_cbor()),
            timeout,
            expected_id=contact.node_id,
        )
        if resp is None or resp.msg_type != MSG_STORE_RESPONSE:
            return False
        return StoreResponse.from_cbor(resp.payload).accepted

    async def send_find_value(self, contact, key, timeout=5.0):
        req_id = secrets.token_bytes(16)
        req = FindValueRequest(
            key=key,
            sender_node_id=self.identity.node_id,
            sender_host=self.advertised_host,
            sender_port=self.advertised_port,
            sender_public_key=self.identity.public_key_bytes,
        )
        resp = await self._secure_call(
            contact.host,
            contact.port,
            Frame(PROTOCOL_VERSION, MSG_FIND_VALUE_REQUEST, 0, req_id, req.to_cbor()),
            timeout,
            expected_id=contact.node_id,
        )
        if resp is None or resp.msg_type != MSG_FIND_VALUE_RESPONSE:
            return None, []
        parsed = FindValueResponse.from_cbor(resp.payload)
        record = (
            NodeRecord.from_cbor(parsed.record_cbor)
            if parsed.record_cbor is not None
            else None
        )
        contacts = [
            Contact(
                node_id=c.node_id, host=c.host, port=c.port, public_key=c.public_key
            )
            for c in parsed.contacts
            if compute_node_id(c.public_key) == c.node_id
        ]
        return record, contacts

    async def _secure_call(
        self,
        host: str,
        port: int,
        inner_frame: Frame,
        timeout: float = 5.0,
        expected_id=None,
    ) -> Frame | None:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout
        )
        channel = None
        try:
            if self.require_secure_channel:
                channel = await SecureChannel.connect(reader, writer, self.identity)
                if expected_id is not None and channel.peer_node_id != expected_id:
                    raise FrameError("unexpected peer")
                await channel.send(inner_frame)
                resp = await asyncio.wait_for(channel.recv(), timeout=timeout)
            else:
                await write_frame(writer, inner_frame)
                resp = await asyncio.wait_for(read_frame(reader), timeout=timeout)
            if resp is not None and resp.request_id != inner_frame.request_id:
                raise FrameError("request id mismatch")
            return resp
        finally:
            if channel is not None:
                channel.close()
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
