from __future__ import annotations

import asyncio
import logging
import secrets
import time
from dataclasses import dataclass

from .crypto import ake
from .crypto.ake import (
    AKEError,
    AKEState,
    initiator_start,
    responder_receive_init,
    initiator_finish,
    initiator_confirm,
    responder_finish,
    seal,
    open_,
)
from .framing import (
    Frame,
    PROTOCOL_VERSION,
    MSG_TUNNEL_BUILD,
    MSG_TUNNEL_BUILD_OK,
    MSG_TUNNEL_BUILD_FAIL,
    MSG_TUNNEL_DATA,
    MSG_TUNNEL_ACK,
    MSG_TUNNEL_CLOSE,
)
from .messages import (
    TunnelBuildRequest,
    TunnelBuildOk,
    TunnelBuildFail,
    TunnelData,
    TunnelAck,
    TunnelClose,
    AppMessage,
    AppAck,
    TunnelHop as TunnelHopMsg,
)
from .secure_channel import SecureChannel
from .tunnel import (
    Tunnel,
    TunnelRoute,
    TunnelHop,
    TunnelState,
    build_route_from_candidates,
    MIN_RELAYS_ADVANCED,
    MAX_HOPS_DEFAULT,
    TUNNEL_TTL_DEFAULT,
)

log = logging.getLogger("overlay.tunnel_manager")


class TunnelError(Exception):
    pass


@dataclass
class RelayEntry:
    route: TunnelRoute
    next_hop: TunnelHop | None
    prev_hop: TunnelHop | None


from .files import Receiver, MAGIC


class TunnelManager:
    def __init__(self, node):
        self.node = node
        self.tunnels: dict[bytes, Tunnel] = {}
        self.relay_entries: dict[bytes, RelayEntry] = {}
        self.files = Receiver(
            node.config.state_dir / "received",
            node.config.file_timeout_s,
            node.config.max_file_bytes,
        )
        self.inbox: asyncio.Queue = asyncio.Queue()
        self._lock = asyncio.Lock()
        self._e2e_out: dict[bytes, AKEState] = {}
        self._hs_waiters: dict[tuple[bytes, str], asyncio.Future] = {}

    async def build_tunnel(
        self,
        recipient_node_id: bytes,
        min_relays: int = MIN_RELAYS_ADVANCED,
        max_hops: int = MAX_HOPS_DEFAULT,
        ttl_seconds: int = TUNNEL_TTL_DEFAULT,
        build_timeout: float = 10.0,
        exclude: set[bytes] | None = None,
        selected=None,
    ) -> Tunnel:
        exclude = exclude or set()
        target = await self.node.resolve(recipient_node_id)
        if target is None:
            raise TunnelError("recipient not found in DHT")
        r_host, r_port = target.addresses[0]
        recipient_hop = TunnelHop(
            node_id=recipient_node_id,
            host=r_host,
            port=r_port,
            public_key=target.identity_public_key,
        )
        candidates = [
            c
            for c in self.node.routing_table.all_contacts()
            if c.node_id not in exclude and (selected is None or c.node_id in selected)
        ]
        initiator_hop = TunnelHop(
            node_id=self.node.identity.node_id,
            host=self.node.config.listen_host,
            port=self.node.config.listen_port,
            public_key=self.node.identity.public_key_bytes,
        )
        try:
            route = build_route_from_candidates(
                initiator_hop,
                recipient_hop,
                candidates,
                min_relays=min_relays,
                max_hops=max_hops,
                ttl_seconds=ttl_seconds,
            )
        except ValueError as exc:
            raise TunnelError(f"cannot build route: {exc}") from exc

        tunnel = Tunnel(route)
        async with self._lock:
            self.tunnels[route.tunnel_id] = tunnel

        log.info(
            "tunnel %s BUILDING: route=%s relays=%d",
            route.tunnel_id.hex()[:8],
            " -> ".join(h.node_id.hex()[:8] for h in route.hops),
            route.relay_count(),
        )
        req = TunnelBuildRequest(
            tunnel_id=route.tunnel_id,
            route=[
                TunnelHopMsg(
                    node_id=h.node_id,
                    host=h.host,
                    port=h.port,
                    public_key=h.public_key,
                )
                for h in route.hops
            ],
            max_hops=max_hops,
            ttl_seconds=ttl_seconds,
            initiator_node_id=self.node.identity.node_id,
        )
        first_relay = route.hops[1]
        try:
            resp = await self._send_tunnel_build(first_relay, req, build_timeout)
        except Exception as exc:
            tunnel.mark_dead(f"build rpc failed: {exc}")
            raise TunnelError(f"build failed: {exc}") from exc
        if not resp.get("ok"):
            tunnel.mark_dead(resp.get("reason", "build failed"))
            raise TunnelError(f"build failed: {resp.get('reason')}")
        tunnel.mark_active()
        log.info(
            "tunnel %s ACTIVE (build %.1fms)",
            route.tunnel_id.hex()[:8],
            tunnel.stats.build_duration_ms(),
        )
        return tunnel

    async def _send_tunnel_build(
        self,
        first_relay: TunnelHop,
        req: TunnelBuildRequest,
        timeout: float,
    ) -> dict:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(first_relay.host, first_relay.port),
            timeout=timeout,
        )
        channel = None
        try:
            channel = await SecureChannel.connect(reader, writer, self.node.identity)
            if channel.peer_node_id != first_relay.node_id:
                raise TunnelError("unexpected peer on build")
            req_id = secrets.token_bytes(16)
            await channel.send(
                Frame(
                    PROTOCOL_VERSION,
                    MSG_TUNNEL_BUILD,
                    0,
                    req_id,
                    req.to_cbor(),
                )
            )
            resp = await asyncio.wait_for(channel.recv(), timeout=timeout)
            if resp is None:
                return {"ok": False, "reason": "closed"}
            if resp.msg_type == MSG_TUNNEL_BUILD_OK:
                return {
                    "ok": True,
                    "acknowledged_by": TunnelBuildOk.from_cbor(
                        resp.payload
                    ).acknowledged_by,
                }
            if resp.msg_type == MSG_TUNNEL_BUILD_FAIL:
                return {
                    "ok": False,
                    "reason": TunnelBuildFail.from_cbor(resp.payload).reason,
                }
            return {"ok": False, "reason": f"unexpected 0x{resp.msg_type:02x}"}
        finally:
            if channel is not None:
                channel.close()
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def _forward_tunnel_build(
        self,
        next_hop: TunnelHop,
        req: TunnelBuildRequest,
    ) -> dict:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(next_hop.host, next_hop.port),
            timeout=5.0,
        )
        channel = None
        try:
            channel = await SecureChannel.connect(reader, writer, self.node.identity)
            if channel.peer_node_id != next_hop.node_id:
                return {"ok": False, "reason": "peer mismatch"}
            await channel.send(
                Frame(
                    PROTOCOL_VERSION,
                    MSG_TUNNEL_BUILD,
                    0,
                    req.tunnel_id,
                    req.to_cbor(),
                )
            )
            resp = await asyncio.wait_for(channel.recv(), timeout=5.0)
            if resp is None:
                return {"ok": False, "reason": "closed"}
            if resp.msg_type == MSG_TUNNEL_BUILD_OK:
                return {
                    "ok": True,
                    "acknowledged_by": TunnelBuildOk.from_cbor(
                        resp.payload
                    ).acknowledged_by,
                }
            if resp.msg_type == MSG_TUNNEL_BUILD_FAIL:
                return {
                    "ok": False,
                    "reason": TunnelBuildFail.from_cbor(resp.payload).reason,
                }
            return {"ok": False, "reason": "unexpected"}
        finally:
            if channel is not None:
                channel.close()
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def handle_tunnel_build(
        self,
        req: TunnelBuildRequest,
        channel: SecureChannel,
    ) -> None:
        route = TunnelRoute(
            tunnel_id=req.tunnel_id,
            hops=[
                TunnelHop(
                    node_id=h.node_id,
                    host=h.host,
                    port=h.port,
                    public_key=h.public_key,
                )
                for h in req.route
            ],
            initiator_id=req.initiator_node_id,
            recipient_id=req.route[-1].node_id,
            created_at=time.time(),
            ttl_seconds=req.ttl_seconds,
            max_hops=req.max_hops,
        )
        my_id = self.node.identity.node_id
        route.validate()
        my_idx = next((i for i, h in enumerate(route.hops) if h.node_id == my_id), None)
        if my_idx is None:
            await self._send_build_fail(channel, req.tunnel_id, "not in route", my_id)
            return

        if route.is_recipient(my_id):
            async with self._lock:
                self.relay_entries[req.tunnel_id] = RelayEntry(
                    route=route,
                    next_hop=None,
                    prev_hop=route.prev_hop(my_id),
                )
            await channel.send(
                Frame(
                    PROTOCOL_VERSION,
                    MSG_TUNNEL_BUILD_OK,
                    0,
                    req.tunnel_id,
                    TunnelBuildOk(req.tunnel_id, my_id).to_cbor(),
                )
            )
            log.info("tunnel %s: recipient registered", req.tunnel_id.hex()[:8])
            return

        next_hop = route.next_hop(my_id)
        prev_hop = route.prev_hop(my_id)
        if next_hop is None or prev_hop is None:
            await self._send_build_fail(channel, req.tunnel_id, "broken route", my_id)
            return
        async with self._lock:
            self.relay_entries[req.tunnel_id] = RelayEntry(
                route=route,
                next_hop=next_hop,
                prev_hop=prev_hop,
            )
        try:
            result = await self._forward_tunnel_build(next_hop, req)
        except Exception as exc:
            await self._send_build_fail(
                channel, req.tunnel_id, f"forward failed: {exc}", my_id
            )
            async with self._lock:
                self.relay_entries.pop(req.tunnel_id, None)
            return
        if result["ok"]:
            await channel.send(
                Frame(
                    PROTOCOL_VERSION,
                    MSG_TUNNEL_BUILD_OK,
                    0,
                    req.tunnel_id,
                    TunnelBuildOk(req.tunnel_id, result["acknowledged_by"]).to_cbor(),
                )
            )
        else:
            await self._send_build_fail(channel, req.tunnel_id, result["reason"], my_id)
            async with self._lock:
                self.relay_entries.pop(req.tunnel_id, None)

    async def _send_build_fail(self, channel, tunnel_id, reason, node_id):
        await channel.send(
            Frame(
                PROTOCOL_VERSION,
                MSG_TUNNEL_BUILD_FAIL,
                0,
                tunnel_id,
                TunnelBuildFail(tunnel_id, reason, node_id).to_cbor(),
            )
        )

    async def send_message(
        self,
        tunnel_id: bytes,
        body: bytes,
        timeout: float = 15.0,
        message_id=None,
    ) -> tuple[bool, bytes]:
        tunnel = self.tunnels.get(tunnel_id)
        if tunnel is None:
            raise TunnelError("unknown tunnel")
        if time.time() >= tunnel.route.created_at + tunnel.route.ttl_seconds:
            tunnel.mark_dead("expired")
            raise TunnelError("expired")
        if tunnel.state != TunnelState.ACTIVE:
            raise TunnelError(f"tunnel not active: {tunnel.state}")

        if tunnel_id not in self._e2e_out:
            ok = await self._e2e_handshake_via_tunnel(tunnel, timeout)
            if not ok:
                log.warning(
                    "send_message: e2e handshake failed for %s", tunnel_id.hex()[:8]
                )
                tunnel.mark_degraded("e2e handshake failed")
                return False, b""

        state = self._e2e_out[tunnel_id]
        message_id = message_id or secrets.token_bytes(16)
        app = AppMessage(
            message_id=message_id,
            sender_node_id=self.node.identity.node_id,
            recipient_node_id=tunnel.route.recipient_id,
            body=body,
        )
        ct = seal(state, app.to_cbor(), aad=state.session_id)
        data = TunnelData(tunnel_id=tunnel_id, direction="app", encrypted_payload=ct)
        ack = await self._send_data_along_route(tunnel, data, timeout)
        if (
            ack is None
            or not ack.success
            or ack.message_id != message_id
            or ack.tunnel_id != tunnel_id
        ):
            tunnel.mark_degraded(ack.reason if ack else "no ack")
            return False, message_id
        tunnel.stats.data_sent += 1
        tunnel.stats.data_acked += 1
        tunnel.mark_message_processed(message_id)
        log.info(
            "tunnel %s: msg %s delivered (%d bytes)",
            tunnel_id.hex()[:8],
            message_id.hex()[:8],
            len(body),
        )
        return True, message_id

    async def _e2e_handshake_via_tunnel(
        self,
        tunnel: Tunnel,
        timeout: float,
    ) -> bool:
        state, hello_init = initiator_start(self.node.identity)
        tunnel_id = tunnel.tunnel_id

        fut = asyncio.get_event_loop().create_future()
        self._hs_waiters[(tunnel_id, "hs_resp")] = fut

        d1 = TunnelData(tunnel_id, "hs_init", ake.cbor2.dumps(hello_init))
        r1 = await self._send_data_along_route(tunnel, d1, timeout)
        if r1 is None or not r1.success:
            self._hs_waiters.pop((tunnel_id, "hs_resp"), None)
            return False

        try:
            hello_resp = await asyncio.wait_for(fut, timeout=timeout)
        except asyncio.TimeoutError:
            self._hs_waiters.pop((tunnel_id, "hs_resp"), None)
            return False

        initiator_finish(state, hello_resp)
        if state.peer_node_id != tunnel.route.recipient_id:
            raise TunnelError("wrong recipient")
        confirm = initiator_confirm(state, self.node.identity)

        d3 = TunnelData(tunnel_id, "hs_confirm", ake.cbor2.dumps(confirm))
        r3 = await self._send_data_along_route(tunnel, d3, timeout)
        if r3 is None or not r3.success:
            return False
        self._e2e_out[tunnel_id] = state
        return True

    async def _send_data_along_route(
        self,
        tunnel: Tunnel,
        data: TunnelData,
        timeout: float,
    ) -> TunnelAck | None:
        first_relay = tunnel.route.hops[1]
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(first_relay.host, first_relay.port),
            timeout=timeout,
        )
        channel = None
        try:
            channel = await SecureChannel.connect(reader, writer, self.node.identity)
            if channel.peer_node_id != first_relay.node_id:
                raise TunnelError("wrong relay")
            await channel.send(
                Frame(
                    PROTOCOL_VERSION,
                    MSG_TUNNEL_DATA,
                    0,
                    data.tunnel_id,
                    data.to_cbor(),
                )
            )
            resp = await asyncio.wait_for(channel.recv(), timeout=timeout)
            if resp is None or resp.msg_type != MSG_TUNNEL_ACK:
                return None
            return TunnelAck.from_cbor(resp.payload)
        finally:
            if channel is not None:
                channel.close()
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def handle_tunnel_data(
        self,
        data: TunnelData,
        channel: SecureChannel,
    ) -> None:
        my_id = self.node.identity.node_id

        if data.direction == "hs_resp" and data.tunnel_id in self.tunnels:
            try:
                msg = ake.cbor2.loads(data.encrypted_payload)
            except Exception as exc:
                await self._send_tunnel_ack(
                    channel,
                    data.tunnel_id,
                    b"\x00" * 16,
                    False,
                    f"bad hs_resp: {exc}",
                )
                return
            fut = self._hs_waiters.get((data.tunnel_id, "hs_resp"))
            if fut is not None and not fut.done():
                fut.set_result(msg)
            await self._send_tunnel_ack(
                channel,
                data.tunnel_id,
                b"\x00" * 16,
                True,
            )
            return

        entry = self.relay_entries.get(data.tunnel_id)
        if entry and time.time() >= entry.route.created_at + entry.route.ttl_seconds:
            self.relay_entries.pop(data.tunnel_id, None)
            self.node._e2e_sessions.pop(data.tunnel_id, None)
            entry = None

        if entry is not None and entry.route.is_recipient(my_id):
            await self._handle_data_as_recipient(data, channel)
            return

        if entry is None:
            await self._send_tunnel_ack(
                channel,
                data.tunnel_id,
                b"\x00" * 16,
                False,
                "unknown tunnel",
            )
            return

        if data.direction == "hs_resp":
            target = entry.prev_hop
        else:
            target = entry.next_hop
        if target is None:
            await self._send_tunnel_ack(
                channel,
                data.tunnel_id,
                b"\x00" * 16,
                False,
                "no target hop",
            )
            return

        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(target.host, target.port),
                timeout=10.0,
            )
            next_channel = None
            try:
                next_channel = await SecureChannel.connect(
                    reader,
                    writer,
                    self.node.identity,
                )
                if next_channel.peer_node_id != target.node_id:
                    raise TunnelError("wrong forwarding peer")
                await next_channel.send(
                    Frame(
                        PROTOCOL_VERSION,
                        MSG_TUNNEL_DATA,
                        0,
                        data.tunnel_id,
                        data.to_cbor(),
                    )
                )
                resp = await asyncio.wait_for(next_channel.recv(), timeout=10.0)
                if resp is not None and resp.msg_type == MSG_TUNNEL_ACK:
                    ack = TunnelAck.from_cbor(resp.payload)
                    await channel.send(
                        Frame(
                            PROTOCOL_VERSION,
                            MSG_TUNNEL_ACK,
                            0,
                            data.tunnel_id,
                            ack.to_cbor(),
                        )
                    )
                    return
                await self._send_tunnel_ack(
                    channel,
                    data.tunnel_id,
                    b"\x00" * 16,
                    False,
                    "no ack from next",
                )
            finally:
                if next_channel is not None:
                    next_channel.close()
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
        except Exception as exc:
            await self._send_tunnel_ack(
                channel,
                data.tunnel_id,
                b"\x00" * 16,
                False,
                f"forward failed: {exc}",
            )

    async def _handle_data_as_recipient(
        self,
        data: TunnelData,
        channel: SecureChannel,
    ) -> None:
        tunnel_id = data.tunnel_id

        if data.direction == "hs_init":
            msg = ake.cbor2.loads(data.encrypted_payload)
            state, hello_resp = responder_receive_init(self.node.identity, msg)
            if state.peer_node_id != self.relay_entries[tunnel_id].route.initiator_id:
                raise TunnelError("wrong initiator")
            self.node._e2e_sessions[tunnel_id] = state

            await self._send_tunnel_ack(
                channel,
                tunnel_id,
                b"\x00" * 16,
                True,
            )

            d = TunnelData(
                tunnel_id,
                "hs_resp",
                ake.cbor2.dumps(hello_resp),
            )
            await self._send_back_along_route(d)
            return

        if data.direction == "hs_confirm":
            state = self.node._e2e_sessions.get(tunnel_id)
            if state is None:
                await self._send_tunnel_ack(
                    channel,
                    tunnel_id,
                    b"\x00" * 16,
                    False,
                    "no AKEState",
                )
                return
            msg = ake.cbor2.loads(data.encrypted_payload)
            responder_finish(state, msg)
            await self._send_tunnel_ack(channel, tunnel_id, b"\x00" * 16, True)
            log.info("tunnel %s: e2e established (responder)", tunnel_id.hex()[:8])
            return

        if data.direction == "app":
            state = self.node._e2e_sessions.get(tunnel_id)
            if state is None:
                await self._send_tunnel_ack(
                    channel,
                    tunnel_id,
                    b"\x00" * 16,
                    False,
                    "no e2e",
                )
                return
            try:
                pt = open_(state, data.encrypted_payload, aad=state.session_id)
                app = AppMessage.from_cbor(pt)
            except Exception as exc:
                await self._send_tunnel_ack(
                    channel,
                    tunnel_id,
                    b"\x00" * 16,
                    False,
                    f"decrypt: {exc}",
                )
                return
            if (
                app.sender_node_id != state.peer_node_id
                or app.recipient_node_id != self.node.identity.node_id
            ):
                raise TunnelError("wrong endpoint")
            token = (app.sender_node_id, app.message_id)
            if token in self.node._seen_messages:
                await self._send_tunnel_ack(
                    channel,
                    tunnel_id,
                    app.message_id,
                    True,
                    "duplicate",
                )
                return
            if app.body.startswith(MAGIC):
                try:
                    self.files.accept(app.sender_node_id, app.body)
                except Exception:
                    await self._send_tunnel_ack(
                        channel, tunnel_id, app.message_id, False, "invalid file"
                    )
                    return
            else:
                await self.inbox.put(app)
            self.node._seen_messages.add(token)
            log.info(
                "tunnel %s: received msg %s (%d bytes)",
                tunnel_id.hex()[:8],
                app.message_id.hex()[:8],
                len(app.body),
            )
            await self._send_tunnel_ack(channel, tunnel_id, app.message_id, True)
            return

        await self._send_tunnel_ack(
            channel,
            tunnel_id,
            b"\x00" * 16,
            False,
            f"unknown direction {data.direction}",
        )

    async def _send_back_along_route(self, data: TunnelData) -> bool:
        entry = self.relay_entries.get(data.tunnel_id)
        if entry is None or entry.prev_hop is None:
            return False
        prev = entry.prev_hop
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(prev.host, prev.port),
                timeout=10.0,
            )
            ch = None
            try:
                ch = await SecureChannel.connect(reader, writer, self.node.identity)
                if ch.peer_node_id != prev.node_id:
                    raise TunnelError("wrong return peer")
                await ch.send(
                    Frame(
                        PROTOCOL_VERSION,
                        MSG_TUNNEL_DATA,
                        0,
                        data.tunnel_id,
                        data.to_cbor(),
                    )
                )
                resp = await asyncio.wait_for(ch.recv(), timeout=10.0)
                return resp is not None and resp.msg_type == MSG_TUNNEL_ACK
            finally:
                if ch is not None:
                    ch.close()
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
        except Exception:
            return False

    async def _send_tunnel_ack(
        self, channel, tunnel_id, message_id, success, reason=""
    ):
        if not success:
            log.warning(
                "TUNNEL_ACK fail: tunnel=%s reason=%s", tunnel_id.hex()[:8], reason
            )
        await channel.send(
            Frame(
                PROTOCOL_VERSION,
                MSG_TUNNEL_ACK,
                0,
                tunnel_id,
                TunnelAck(tunnel_id, message_id, success, reason).to_cbor(),
            )
        )
