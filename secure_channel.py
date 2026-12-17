from __future__ import annotations

import logging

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
    destroy,
)
from .framing import (
    Frame,
    PROTOCOL_VERSION,
    MSG_HELLO_INIT,
    MSG_HELLO_RESP,
    MSG_HELLO_CONFIRM,
    MSG_SECURE_DATA,
    HEADER_SIZE,
    read_frame,
    write_frame,
)

log = logging.getLogger("overlay.secure_channel")


class SecureChannel:
    def __init__(self, reader, writer, state: AKEState):
        self.reader = reader
        self.writer = writer
        self.state = state
        self.peer_node_id = state.peer_node_id
        self._closed = False

    @classmethod
    async def connect(cls, reader, writer, identity) -> "SecureChannel":
        state, hello_init = initiator_start(identity)
        await write_frame(
            writer,
            Frame(
                PROTOCOL_VERSION,
                MSG_HELLO_INIT,
                0,
                hello_init["session_id"],
                ake.cbor2.dumps(hello_init),
            ),
        )
        resp = await read_frame(reader)
        if resp is None or resp.msg_type != MSG_HELLO_RESP:
            raise AKEError("no HELLO_RESP")
        resp_msg = ake.cbor2.loads(resp.payload)
        initiator_finish(state, resp_msg)
        confirm = initiator_confirm(state, identity)
        await write_frame(
            writer,
            Frame(
                PROTOCOL_VERSION,
                MSG_HELLO_CONFIRM,
                0,
                state.session_id,
                ake.cbor2.dumps(confirm),
            ),
        )
        log.info(
            "secure session established with %s (role=initiator)",
            state.peer_node_id.hex()[:16],
        )
        return cls(reader, writer, state)

    @classmethod
    async def accept(cls, reader, writer, identity) -> "SecureChannel":
        first = await read_frame(reader)
        if first is None or first.msg_type != MSG_HELLO_INIT:
            raise AKEError("expected HELLO_INIT")
        hello_init = ake.cbor2.loads(first.payload)
        state, hello_resp = responder_receive_init(identity, hello_init)
        await write_frame(
            writer,
            Frame(
                PROTOCOL_VERSION,
                MSG_HELLO_RESP,
                0,
                state.session_id,
                ake.cbor2.dumps(hello_resp),
            ),
        )
        confirm = await read_frame(reader)
        if confirm is None or confirm.msg_type != MSG_HELLO_CONFIRM:
            raise AKEError("no HELLO_CONFIRM")
        responder_finish(state, ake.cbor2.loads(confirm.payload))
        log.info(
            "secure session established with %s (role=responder)",
            state.peer_node_id.hex()[:16],
        )
        return cls(reader, writer, state)

    async def send(self, inner_frame: Frame) -> None:
        if self._closed:
            raise AKEError("channel closed")
        plaintext = inner_frame.encode()
        aad = self.state.session_id
        ct = seal(self.state, plaintext, aad)
        outer = Frame(
            PROTOCOL_VERSION,
            MSG_SECURE_DATA,
            0,
            inner_frame.request_id,
            ct,
        )
        await write_frame(self.writer, outer)

    async def recv(self) -> Frame | None:
        if self._closed:
            return None
        outer = await read_frame(self.reader)
        if outer is None:
            return None
        if outer.msg_type != MSG_SECURE_DATA:
            raise AKEError(f"expected SECURE_DATA, got 0x{outer.msg_type:02x}")
        pt = open_(self.state, outer.payload, aad=self.state.session_id)

        if len(pt) < HEADER_SIZE:
            raise AKEError("truncated inner frame")
        v, t, f, rid, plen = Frame.decode_header(pt[:HEADER_SIZE])
        if len(pt) < HEADER_SIZE + plen:
            raise AKEError("inner frame length mismatch")
        return Frame(v, t, f, rid, pt[HEADER_SIZE : HEADER_SIZE + plen])

    def close(self) -> None:
        self._closed = True
        destroy(self.state)
