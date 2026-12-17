import time
import pytest
from pathlib import Path
import tempfile

from overlay.identity import Identity
from overlay.records import (
    NodeRecord,
    RecordError,
    record_key_node,
    record_key_alias,
    DEFAULT_TTL,
)


def _make_record(ident: Identity, seq: int, ttl: int = DEFAULT_TTL) -> NodeRecord:
    now = int(time.time())
    rec = NodeRecord(
        node_id=ident.node_id,
        identity_public_key=ident.public_key_bytes,
        addresses=[("127.0.0.1", 7000)],
        sequence_number=seq,
        issued_at=now,
        expires_at=now + ttl,
    )
    rec.sign(ident._private_key)
    return rec


def test_sign_and_validate():
    with tempfile.TemporaryDirectory() as tmp:
        ident = Identity.load_or_create(Path(tmp))
        rec = _make_record(ident, 1)
        rec.validate()


def test_record_roundtrip_cbor():
    with tempfile.TemporaryDirectory() as tmp:
        ident = Identity.load_or_create(Path(tmp))
        rec = _make_record(ident, 1)
        raw = rec.to_cbor()
        rec2 = NodeRecord.from_cbor(raw)
        rec2.validate()
        assert rec2.node_id == rec.node_id
        assert rec2.signature == rec.signature


def test_invalid_signature_rejected():
    with tempfile.TemporaryDirectory() as tmp:
        ident = Identity.load_or_create(Path(tmp))
        rec = _make_record(ident, 1)

        rec.signature = bytes([rec.signature[0] ^ 0xFF]) + rec.signature[1:]
        with pytest.raises(RecordError, match="signature"):
            rec.validate()


def test_node_id_mismatch_rejected():
    with tempfile.TemporaryDirectory() as tmp1, tempfile.TemporaryDirectory() as tmp2:
        ident1 = Identity.load_or_create(Path(tmp1))
        ident2 = Identity.load_or_create(Path(tmp2))
        rec = _make_record(ident1, 1)

        rec.node_id = ident2.node_id
        with pytest.raises(RecordError, match="node_id"):
            rec.validate()


def test_expired_rejected():
    with tempfile.TemporaryDirectory() as tmp:
        ident = Identity.load_or_create(Path(tmp))
        rec = _make_record(ident, 1)
        rec.expires_at = int(time.time()) - 1
        with pytest.raises(RecordError, match="expired"):
            rec.validate()


def test_keys():
    node_id = b"\x11" * 32
    k1 = record_key_node(node_id)
    k2 = record_key_alias("Alice")
    k3 = record_key_alias("alice")
    assert k1 == record_key_node(node_id)
    assert k2 == k3
