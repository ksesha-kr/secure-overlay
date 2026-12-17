import time
import pytest
from pathlib import Path
import tempfile

from overlay.identity import Identity
from overlay.records import NodeRecord, DEFAULT_TTL
from overlay.storage import RecordStorage


def _make(ident: Identity, seq: int, ttl: int = DEFAULT_TTL) -> NodeRecord:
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


async def test_put_get():
    with tempfile.TemporaryDirectory() as tmp:
        ident = Identity.load_or_create(Path(tmp))
        s = RecordStorage()
        rec = _make(ident, 1)
        assert await s.put(rec.node_key(), rec) is True
        got = await s.get(rec.node_key())
        assert got is not None and got.signature == rec.signature


async def test_rollback_rejected():
    with tempfile.TemporaryDirectory() as tmp:
        ident = Identity.load_or_create(Path(tmp))
        s = RecordStorage()
        r2 = _make(ident, 2)
        r1 = _make(ident, 1)
        assert await s.put(r2.node_key(), r2)

        assert await s.put(r1.node_key(), r1) is False
        got = await s.get(r2.node_key())
        assert got.sequence_number == 2


async def test_update_accepted():
    with tempfile.TemporaryDirectory() as tmp:
        ident = Identity.load_or_create(Path(tmp))
        s = RecordStorage()
        r1 = _make(ident, 1)
        r2 = _make(ident, 2)
        assert await s.put(r1.node_key(), r1)
        assert await s.put(r2.node_key(), r2)
        got = await s.get(r2.node_key())
        assert got.sequence_number == 2


async def test_purge_expired():
    with tempfile.TemporaryDirectory() as tmp:
        ident = Identity.load_or_create(Path(tmp))
        s = RecordStorage()
        rec = _make(ident, 1)
        rec.expires_at = int(time.time()) - 10

        assert await s.put(rec.node_key(), rec) is False

        s2 = RecordStorage()
        live = _make(ident, 2)
        assert await s2.put(live.node_key(), live)

        live.expires_at = int(time.time()) - 1
        n = await s2.purge_expired()
        assert n == 1
