from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field

import cbor2
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .identity import compute_node_id


MAX_RECORD_SIZE = 4096
MAX_ADDRESSES = 8
MIN_TTL = 120
MAX_TTL = 300
DEFAULT_TTL = 240
REPUBLISH_INTERVAL = DEFAULT_TTL // 2


def normalize_alias(alias: str) -> str:
    return alias.strip().lower()


def record_key_node(node_id: bytes) -> bytes:
    return hashlib.sha256(b"node:" + node_id).digest()


def record_key_alias(alias: str) -> bytes:
    return hashlib.sha256(b"alias:" + normalize_alias(alias).encode("utf-8")).digest()


def _canonical_signed_bytes(
    node_id: bytes,
    public_key: bytes,
    addresses: list[tuple[str, int]],
    sequence_number: int,
    issued_at: int,
    expires_at: int,
    alias: str | None,
) -> bytes:
    sorted_addrs = sorted(addresses, key=lambda a: (a[0], a[1]))
    body = {
        "node_id": node_id,
        "public_key": public_key,
        "addresses": [[h, p] for (h, p) in sorted_addrs],
        "sequence_number": sequence_number,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "alias": alias,
    }
    return cbor2.dumps(body)


class RecordError(Exception):
    pass


@dataclass
class NodeRecord:
    node_id: bytes
    identity_public_key: bytes
    addresses: list[tuple[str, int]]
    sequence_number: int
    issued_at: int
    expires_at: int
    signature: bytes = b""
    alias: str | None = None

    def node_key(self) -> bytes:
        return record_key_node(self.node_id)

    def alias_key(self) -> bytes | None:
        return record_key_alias(self.alias) if self.alias else None

    def to_cbor(self) -> bytes:
        d = {
            "node_id": self.node_id,
            "public_key": self.identity_public_key,
            "addresses": [[h, p] for (h, p) in self.addresses],
            "sequence_number": self.sequence_number,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "signature": self.signature,
            "alias": self.alias,
        }
        raw = cbor2.dumps(d)
        if len(raw) > MAX_RECORD_SIZE:
            raise RecordError(f"record too large: {len(raw)} > {MAX_RECORD_SIZE}")
        return raw

    @classmethod
    def from_cbor(cls, raw: bytes) -> "NodeRecord":
        if len(raw) > MAX_RECORD_SIZE:
            raise RecordError(f"record too large: {len(raw)} > {MAX_RECORD_SIZE}")
        d = cbor2.loads(raw)
        try:
            addrs = [(str(h), int(p)) for (h, p) in d["addresses"]]
            return cls(
                node_id=bytes(d["node_id"]),
                identity_public_key=bytes(d["public_key"]),
                addresses=addrs,
                sequence_number=int(d["sequence_number"]),
                issued_at=int(d["issued_at"]),
                expires_at=int(d["expires_at"]),
                signature=bytes(d["signature"]),
                alias=d.get("alias"),
            )
        except (KeyError, ValueError, TypeError) as exc:
            raise RecordError(f"malformed record: {exc}") from exc

    def signing_payload(self) -> bytes:
        return _canonical_signed_bytes(
            self.node_id,
            self.identity_public_key,
            self.addresses,
            self.sequence_number,
            self.issued_at,
            self.expires_at,
            self.alias,
        )

    def sign(self, private_key) -> None:
        self.signature = private_key.sign(self.signing_payload())

    def validate(self, now: float | None = None) -> None:
        now = now if now is not None else time.time()

        if not (1 <= len(self.addresses) <= MAX_ADDRESSES):
            raise RecordError(
                f"addresses count {len(self.addresses)} not in 1..{MAX_ADDRESSES}"
            )
        for host, port in self.addresses:
            if not host or not isinstance(host, str):
                raise RecordError("invalid address host")
            if not (1 <= port <= 65535):
                raise RecordError(f"invalid port {port}")
            if len(host) > 255:
                raise RecordError("address host too long")

        expected = compute_node_id(self.identity_public_key)
        if expected != self.node_id:
            raise RecordError("node_id does not match public_key")

        if self.expires_at <= now:
            raise RecordError("record expired")
        if self.issued_at > now + 60:
            raise RecordError("issued_at in the future")
        if self.expires_at - self.issued_at < MIN_TTL:
            raise RecordError("TTL too small")
        if self.expires_at - self.issued_at > MAX_TTL + 60:
            raise RecordError("TTL too large")

        if not self.signature:
            raise RecordError("missing signature")
        try:
            pub = Ed25519PublicKey.from_public_bytes(self.identity_public_key)
            pub.verify(self.signature, self.signing_payload())
        except InvalidSignature as exc:
            raise RecordError("invalid signature") from exc

    def is_expired(self, now: float | None = None) -> bool:
        now = now if now is not None else time.time()
        return self.expires_at <= now
