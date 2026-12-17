from dataclasses import dataclass
import cbor2


@dataclass
class PingPayload:
    node_id: bytes
    public_key: bytes

    def to_cbor(self) -> bytes:
        return cbor2.dumps({"node_id": self.node_id, "public_key": self.public_key})

    @classmethod
    def from_cbor(cls, raw: bytes) -> "PingPayload":
        d = cbor2.loads(raw)
        return cls(node_id=d["node_id"], public_key=d["public_key"])


@dataclass
class PongPayload:
    node_id: bytes
    public_key: bytes

    def to_cbor(self) -> bytes:
        return cbor2.dumps({"node_id": self.node_id, "public_key": self.public_key})

    @classmethod
    def from_cbor(cls, raw: bytes) -> "PongPayload":
        d = cbor2.loads(raw)
        return cls(node_id=d["node_id"], public_key=d["public_key"])


@dataclass
class ErrorPayload:
    code: int
    message: str

    def to_cbor(self) -> bytes:
        return cbor2.dumps({"code": self.code, "message": self.message})

    @classmethod
    def from_cbor(cls, raw: bytes) -> "ErrorPayload":
        d = cbor2.loads(raw)
        return cls(code=d["code"], message=d["message"])


@dataclass
class ContactPayload:
    node_id: bytes
    host: str
    port: int
    public_key: bytes

    def to_cbor(self) -> dict:
        return {
            "node_id": self.node_id,
            "host": self.host,
            "port": self.port,
            "public_key": self.public_key,
        }

    @classmethod
    def from_cbor(cls, d: dict) -> "ContactPayload":
        return cls(
            node_id=d["node_id"],
            host=d["host"],
            port=int(d["port"]),
            public_key=d["public_key"],
        )


@dataclass
class FindNodeRequest:
    target_id: bytes
    sender_node_id: bytes
    sender_host: str
    sender_port: int
    sender_public_key: bytes

    def to_cbor(self) -> bytes:
        return cbor2.dumps(
            {
                "target_id": self.target_id,
                "sender": {
                    "node_id": self.sender_node_id,
                    "host": self.sender_host,
                    "port": self.sender_port,
                    "public_key": self.sender_public_key,
                },
            }
        )

    @classmethod
    def from_cbor(cls, raw: bytes) -> "FindNodeRequest":
        d = cbor2.loads(raw)
        s = d["sender"]
        return cls(
            target_id=d["target_id"],
            sender_node_id=s["node_id"],
            sender_host=s["host"],
            sender_port=int(s["port"]),
            sender_public_key=s["public_key"],
        )


@dataclass
class FindNodeResponse:
    target_id: bytes
    contacts: list[ContactPayload]

    def to_cbor(self) -> bytes:
        return cbor2.dumps(
            {
                "target_id": self.target_id,
                "contacts": [c.to_cbor() for c in self.contacts],
            }
        )

    @classmethod
    def from_cbor(cls, raw: bytes) -> "FindNodeResponse":
        d = cbor2.loads(raw)
        return cls(
            target_id=d["target_id"],
            contacts=[ContactPayload.from_cbor(c) for c in d["contacts"]],
        )


@dataclass
class StoreRequest:
    key: bytes
    record_cbor: bytes
    sender_node_id: bytes
    sender_host: str
    sender_port: int
    sender_public_key: bytes

    def to_cbor(self) -> bytes:
        return cbor2.dumps(
            {
                "key": self.key,
                "record": self.record_cbor,
                "sender": {
                    "node_id": self.sender_node_id,
                    "host": self.sender_host,
                    "port": self.sender_port,
                    "public_key": self.sender_public_key,
                },
            }
        )

    @classmethod
    def from_cbor(cls, raw: bytes) -> "StoreRequest":
        d = cbor2.loads(raw)
        s = d["sender"]
        return cls(
            key=d["key"],
            record_cbor=d["record"],
            sender_node_id=s["node_id"],
            sender_host=s["host"],
            sender_port=int(s["port"]),
            sender_public_key=s["public_key"],
        )


@dataclass
class StoreResponse:
    key: bytes
    accepted: bool
    reason: str = ""

    def to_cbor(self) -> bytes:
        return cbor2.dumps(
            {
                "key": self.key,
                "accepted": self.accepted,
                "reason": self.reason,
            }
        )

    @classmethod
    def from_cbor(cls, raw: bytes) -> "StoreResponse":
        d = cbor2.loads(raw)
        return cls(
            key=d["key"],
            accepted=bool(d["accepted"]),
            reason=d.get("reason", ""),
        )


@dataclass
class FindValueRequest:
    key: bytes
    sender_node_id: bytes
    sender_host: str
    sender_port: int
    sender_public_key: bytes

    def to_cbor(self) -> bytes:
        return cbor2.dumps(
            {
                "key": self.key,
                "sender": {
                    "node_id": self.sender_node_id,
                    "host": self.sender_host,
                    "port": self.sender_port,
                    "public_key": self.sender_public_key,
                },
            }
        )

    @classmethod
    def from_cbor(cls, raw: bytes) -> "FindValueRequest":
        d = cbor2.loads(raw)
        s = d["sender"]
        return cls(
            key=d["key"],
            sender_node_id=s["node_id"],
            sender_host=s["host"],
            sender_port=int(s["port"]),
            sender_public_key=s["public_key"],
        )


@dataclass
class FindValueResponse:
    key: bytes
    record_cbor: bytes | None
    contacts: list[ContactPayload]

    def to_cbor(self) -> bytes:
        return cbor2.dumps(
            {
                "key": self.key,
                "record": self.record_cbor,
                "contacts": [c.to_cbor() for c in self.contacts],
            }
        )

    @classmethod
    def from_cbor(cls, raw: bytes) -> "FindValueResponse":
        d = cbor2.loads(raw)
        return cls(
            key=d["key"],
            record_cbor=d.get("record"),
            contacts=[ContactPayload.from_cbor(c) for c in d.get("contacts", [])],
        )


@dataclass
class TunnelHop:
    node_id: bytes
    host: str
    port: int
    public_key: bytes

    def to_cbor(self) -> dict:
        return {
            "node_id": self.node_id,
            "host": self.host,
            "port": self.port,
            "public_key": self.public_key,
        }

    @classmethod
    def from_cbor(cls, d: dict) -> "TunnelHop":
        return cls(
            node_id=d["node_id"],
            host=d["host"],
            port=int(d["port"]),
            public_key=d["public_key"],
        )


@dataclass
class TunnelBuildRequest:
    tunnel_id: bytes
    route: list[TunnelHop]
    max_hops: int
    ttl_seconds: int
    initiator_node_id: bytes

    def to_cbor(self) -> bytes:
        return cbor2.dumps(
            {
                "tunnel_id": self.tunnel_id,
                "route": [h.to_cbor() for h in self.route],
                "max_hops": self.max_hops,
                "ttl_seconds": self.ttl_seconds,
                "initiator_node_id": self.initiator_node_id,
            }
        )

    @classmethod
    def from_cbor(cls, raw: bytes) -> "TunnelBuildRequest":
        d = cbor2.loads(raw)
        return cls(
            tunnel_id=d["tunnel_id"],
            route=[TunnelHop.from_cbor(h) for h in d["route"]],
            max_hops=int(d["max_hops"]),
            ttl_seconds=int(d["ttl_seconds"]),
            initiator_node_id=d["initiator_node_id"],
        )


@dataclass
class TunnelBuildOk:
    tunnel_id: bytes
    acknowledged_by: bytes

    def to_cbor(self) -> bytes:
        return cbor2.dumps(
            {
                "tunnel_id": self.tunnel_id,
                "acknowledged_by": self.acknowledged_by,
            }
        )

    @classmethod
    def from_cbor(cls, raw: bytes) -> "TunnelBuildOk":
        d = cbor2.loads(raw)
        return cls(
            tunnel_id=d["tunnel_id"],
            acknowledged_by=d["acknowledged_by"],
        )


@dataclass
class TunnelBuildFail:
    tunnel_id: bytes
    reason: str
    failed_at_node: bytes

    def to_cbor(self) -> bytes:
        return cbor2.dumps(
            {
                "tunnel_id": self.tunnel_id,
                "reason": self.reason,
                "failed_at_node": self.failed_at_node,
            }
        )

    @classmethod
    def from_cbor(cls, raw: bytes) -> "TunnelBuildFail":
        d = cbor2.loads(raw)
        return cls(
            tunnel_id=d["tunnel_id"],
            reason=d["reason"],
            failed_at_node=d["failed_at_node"],
        )


@dataclass
class TunnelData:
    tunnel_id: bytes
    direction: str
    encrypted_payload: bytes

    def to_cbor(self) -> bytes:
        return cbor2.dumps(
            {
                "tunnel_id": self.tunnel_id,
                "direction": self.direction,
                "encrypted_payload": self.encrypted_payload,
            }
        )

    @classmethod
    def from_cbor(cls, raw: bytes) -> "TunnelData":
        d = cbor2.loads(raw)
        return cls(
            tunnel_id=d["tunnel_id"],
            direction=d["direction"],
            encrypted_payload=d["encrypted_payload"],
        )


@dataclass
class TunnelAck:
    tunnel_id: bytes
    message_id: bytes
    success: bool
    reason: str = ""

    def to_cbor(self) -> bytes:
        return cbor2.dumps(
            {
                "tunnel_id": self.tunnel_id,
                "message_id": self.message_id,
                "success": self.success,
                "reason": self.reason,
            }
        )

    @classmethod
    def from_cbor(cls, raw: bytes) -> "TunnelAck":
        d = cbor2.loads(raw)
        return cls(
            tunnel_id=d["tunnel_id"],
            message_id=d["message_id"],
            success=bool(d["success"]),
            reason=d.get("reason", ""),
        )


@dataclass
class TunnelClose:
    tunnel_id: bytes
    reason: str = ""

    def to_cbor(self) -> bytes:
        return cbor2.dumps(
            {
                "tunnel_id": self.tunnel_id,
                "reason": self.reason,
            }
        )

    @classmethod
    def from_cbor(cls, raw: bytes) -> "TunnelClose":
        d = cbor2.loads(raw)
        return cls(tunnel_id=d["tunnel_id"], reason=d.get("reason", ""))


@dataclass
class AppMessage:
    message_id: bytes
    sender_node_id: bytes
    recipient_node_id: bytes
    body: bytes

    def to_cbor(self) -> bytes:
        return cbor2.dumps(
            {
                "message_id": self.message_id,
                "sender_node_id": self.sender_node_id,
                "recipient_node_id": self.recipient_node_id,
                "body": self.body,
            }
        )

    @classmethod
    def from_cbor(cls, raw: bytes) -> "AppMessage":
        d = cbor2.loads(raw)
        return cls(
            message_id=d["message_id"],
            sender_node_id=d["sender_node_id"],
            recipient_node_id=d["recipient_node_id"],
            body=d["body"],
        )


@dataclass
class AppAck:
    message_id: bytes
    success: bool

    def to_cbor(self) -> bytes:
        return cbor2.dumps(
            {
                "message_id": self.message_id,
                "success": self.success,
            }
        )

    @classmethod
    def from_cbor(cls, raw: bytes) -> "AppAck":
        d = cbor2.loads(raw)
        return cls(message_id=d["message_id"], success=bool(d["success"]))
