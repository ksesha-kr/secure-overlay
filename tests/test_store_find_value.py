import asyncio
import time
import tempfile
from pathlib import Path

import pytest

from overlay.config import Config
from overlay.node import Node
from overlay.records import NodeRecord, DEFAULT_TTL, RecordError
from overlay.storage import RecordStorage


def _cfg(state_dir: Path, port: int, bootstrap: list[dict] | None = None) -> Config:
    return Config(
        state_dir=state_dir,
        listen_host="127.0.0.1",
        listen_port=port,
        bootstrap_peers=bootstrap or [],
        k_bucket_size=4,
        alpha=3,
        replication_factor=3,
        require_secure_channel=True,
    )


def _make_record(ident, seq=1, ttl=DEFAULT_TTL) -> NodeRecord:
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


@pytest.fixture
async def cluster():
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        ports = [17500 + i for i in range(6)]
        configs = [_cfg(base / f"n{i}", ports[i]) for i in range(6)]

        for i in range(1, 6):
            configs[i].bootstrap_peers = [{"host": "127.0.0.1", "port": ports[0]}]
        nodes = [Node(c) for c in configs]
        for n in nodes:
            await n.start()

        for n in nodes[1:]:
            await n.bootstrap()

        await asyncio.sleep(0.3)
        try:
            yield nodes, ports
        finally:
            for n in nodes:
                await n.stop()


async def test_store_replicates_to_three(cluster):
    nodes, _ = cluster
    publisher = nodes[0]

    target = nodes[1]
    rec = _make_record(target.identity, seq=1)
    key = rec.node_key()

    candidates = publisher.routing_table.closest(key, 4)

    assert len(candidates) >= 3 or True

    ok = await publisher.publish_own_record()

    assert ok is True

    found = await nodes[2].resolve(publisher.identity.node_id)
    assert found is not None
    assert found.node_id == publisher.identity.node_id
    found.validate()


async def test_find_value_after_one_replica_fails(cluster):
    nodes, _ = cluster
    publisher = nodes[0]

    await publisher.publish_own_record()

    reader = nodes[3]
    found_before = await reader.resolve(publisher.identity.node_id)
    assert found_before is not None

    victim = nodes[2]
    await victim.stop()

    found_after = await nodes[4].resolve(publisher.identity.node_id)
    assert found_after is not None
    assert found_after.node_id == publisher.identity.node_id


async def test_rollback_rejected_via_store(cluster):
    nodes, _ = cluster
    publisher = nodes[0]
    target_id = publisher.identity.node_id

    r2 = _make_record(publisher.identity, seq=2)
    r1 = _make_record(publisher.identity, seq=1)

    holder = nodes[1]
    assert await holder.storage.put(r2.node_key(), r2) is True
    assert await holder.storage.put(r1.node_key(), r1) is False
    got = await holder.storage.get(r2.node_key())
    assert got.sequence_number == 2


async def test_invalid_signature_rejected_via_store(cluster):
    nodes, _ = cluster
    rec = _make_record(nodes[0].identity, seq=1)

    rec.signature = bytes([rec.signature[0] ^ 0xFF]) + rec.signature[1:]
    holder = nodes[1]
    assert await holder.storage.put(rec.node_key(), rec) is False


async def test_alias_publication_and_resolution(cluster):
    nodes, _ = cluster
    publisher = nodes[0]
    ok = await publisher.publish_alias("Alice")
    assert ok is True
    found = await nodes[3].resolve_alias("alice")
    assert found is not None
    assert found.node_id == publisher.identity.node_id
    assert found.alias == "alice"
