import struct
from dataclasses import dataclass

HEADER_FMT = "!BBH16sI"
HEADER_SIZE = struct.calcsize(HEADER_FMT)

PROTOCOL_VERSION = 1
MAX_FRAME_PAYLOAD = 65536


MSG_PING = 0x01
MSG_PONG = 0x02
MSG_ERROR = 0x7F

MSG_FIND_NODE_REQUEST = 0x03
MSG_FIND_NODE_RESPONSE = 0x04

MSG_STORE_REQUEST = 0x05
MSG_STORE_RESPONSE = 0x06
MSG_FIND_VALUE_REQUEST = 0x07
MSG_FIND_VALUE_RESPONSE = 0x08

MSG_HELLO_INIT = 0x20
MSG_HELLO_RESP = 0x21
MSG_HELLO_CONFIRM = 0x22
MSG_SECURE_DATA = 0x30

MSG_TUNNEL_BUILD = 0x40
MSG_TUNNEL_BUILD_OK = 0x41
MSG_TUNNEL_BUILD_FAIL = 0x42
MSG_TUNNEL_DATA = 0x43
MSG_TUNNEL_ACK = 0x44
MSG_TUNNEL_CLOSE = 0x45
MSG_APP_MESSAGE = 0x50
MSG_APP_ACK = 0x51


MSG_NAMES = {
    MSG_PING: "PING",
    MSG_PONG: "PONG",
    MSG_FIND_NODE_REQUEST: "FIND_NODE_REQUEST",
    MSG_FIND_NODE_RESPONSE: "FIND_NODE_RESPONSE",
    MSG_ERROR: "ERROR",
    MSG_STORE_REQUEST: "STORE_REQUEST",
    MSG_STORE_RESPONSE: "STORE_RESPONSE",
    MSG_FIND_VALUE_REQUEST: "FIND_VALUE_REQUEST",
    MSG_FIND_VALUE_RESPONSE: "FIND_VALUE_RESPONSE",
    MSG_HELLO_INIT: "HELLO_INIT",
    MSG_HELLO_RESP: "HELLO_RESP",
    MSG_HELLO_CONFIRM: "HELLO_CONFIRM",
    MSG_SECURE_DATA: "SECURE_DATA",
    MSG_TUNNEL_BUILD: "TUNNEL_BUILD",
    MSG_TUNNEL_BUILD_OK: "TUNNEL_BUILD_OK",
    MSG_TUNNEL_BUILD_FAIL: "TUNNEL_BUILD_FAIL",
    MSG_TUNNEL_DATA: "TUNNEL_DATA",
    MSG_TUNNEL_ACK: "TUNNEL_ACK",
    MSG_TUNNEL_CLOSE: "TUNNEL_CLOSE",
    MSG_APP_MESSAGE: "APP_MESSAGE",
    MSG_APP_ACK: "APP_ACK",
}


class FrameError(Exception):
    pass


@dataclass
class Frame:
    version: int
    msg_type: int
    flags: int
    request_id: bytes
    payload: bytes

    def encode(self) -> bytes:
        if len(self.payload) > MAX_FRAME_PAYLOAD:
            raise FrameError(f"payload {len(self.payload)} > {MAX_FRAME_PAYLOAD}")
        header = struct.pack(
            HEADER_FMT,
            self.version,
            self.msg_type,
            self.flags,
            self.request_id,
            len(self.payload),
        )
        return header + self.payload

    @classmethod
    def decode_header(cls, raw: bytes) -> tuple[int, int, int, bytes, int]:
        if len(raw) != HEADER_SIZE:
            raise FrameError(f"header must be {HEADER_SIZE} bytes, got {len(raw)}")
        version, msg_type, flags, request_id, payload_len = struct.unpack(
            HEADER_FMT, raw
        )
        return version, msg_type, flags, request_id, payload_len


async def read_frame(reader) -> Frame | None:
    try:
        header_raw = await reader.readexactly(HEADER_SIZE)
    except Exception as exc:
        if exc.__class__.__name__ == "IncompleteReadError":
            pe = exc.partial
            if len(pe) == 0:
                return None
            raise FrameError("EOF inside header") from exc
        raise

    version, msg_type, flags, request_id, payload_len = Frame.decode_header(header_raw)

    if version != PROTOCOL_VERSION:
        raise FrameError(f"unknown version {version}")
    if payload_len > MAX_FRAME_PAYLOAD:
        raise FrameError(f"payload_length {payload_len} exceeds max")

    try:
        payload = await reader.readexactly(payload_len)
    except Exception as exc:
        if exc.__class__.__name__ == "IncompleteReadError":
            raise FrameError("EOF inside payload") from exc
        raise

    return Frame(version, msg_type, flags, request_id, payload)


async def write_frame(writer, frame: Frame) -> None:
    global wire_bytes
    data = frame.encode()
    wire_bytes += len(data)
    writer.write(data)
    await writer.drain()


wire_bytes = 0
