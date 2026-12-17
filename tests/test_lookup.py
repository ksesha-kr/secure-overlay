import tempfile
from pathlib import Path

import pytest

from overlay.config import Config
from overlay.node import Node
from overlay.kbucket import Contact


def _cfg(state_dir: Path, port: int) -> Config:
    return Config(
        state_dir=state_dir,
        listen_host="127.0.0.1",
        listen_port=port,
        bootstrap_peers=[],
        k_bucket_size=4,
        alpha=3,
        require_secure_channel=True,
    )


@pytest.fixture
async def chain():
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        ports = [17301, 17302, 17303, 17304, 17305]
        nodes = [Node(_cfg(base / f"n{i}", p)) for i, p in enumerate(ports)]
        for n in nodes:
            await n.start()

        for i in range(len(nodes) - 1):
            a, b = nodes[i], nodes[i + 1]
            contact = Contact(
                node_id=b.identity.node_id,
                host="127.0.0.1",
                port=ports[i + 1],
                public_key=b.identity.public_key_bytes,
            )
            await a.routing_table.add_contact(contact)

        try:
            yield nodes, ports
        finally:
            for n in nodes:
                await n.stop()


async def test_find_node_rpc_direct(chain):
    nodes, ports = chain
    a, b, c = nodes[0], nodes[1], nodes[2]

    b_contact = a.routing_table.get(b.identity.node_id)
    assert b_contact is not None

    contacts = await a.transport.send_find_node(b_contact, target_id=c.identity.node_id)
    assert contacts is not None
    found = {x.node_id for x in contacts}
    assert c.identity.node_id in found


async def test_lookup_target_absent_from_initiator(chain):
    nodes, _ = chain
    a, e = nodes[0], nodes[4]

    assert a.routing_table.get(e.identity.node_id) is None

    result = await a.find_node(e.identity.node_id)

    result_ids = [c.node_id for c in result]
    assert e.identity.node_id in result_ids, (
        f"E not found. result={[x.hex()[:8] for x in result_ids]}"
    )


async def test_lookup_uses_intermediate_node(chain):
    nodes, _ = chain
    a, e = nodes[0], nodes[4]

    lookup = __import__("overlay.lookup", fromlist=["IterativeLookup"]).IterativeLookup(
        owner_id=a.identity.node_id,
        find_node_rpc=a.transport.send_find_node,
        alpha=3,
        k=4,
    )
    initial = a.routing_table.closest(e.identity.node_id, 4)
    result, stats = await lookup.lookup(e.identity.node_id, initial)

    assert stats.rpc_count >= 1

    assert stats.success

    assert len(stats.queried_by_iteration) >= 1


async def test_lookup_stats_journaled(chain):
    nodes, _ = chain
    a, e = nodes[0], nodes[4]

    from overlay.lookup import IterativeLookup

    lookup = IterativeLookup(
        owner_id=a.identity.node_id,
        find_node_rpc=a.transport.send_find_node,
    )
    _, stats = await lookup.lookup(
        e.identity.node_id,
        a.routing_table.closest(e.identity.node_id, 4),
    )

    assert stats.lookup_id
    assert stats.initiator_id == a.identity.node_id
    assert stats.target_id == e.identity.node_id
    assert stats.rpc_count >= 1
    assert stats.iterations >= 1
    assert stats.duration_ms >= 0
    assert isinstance(stats.result_ids, list)
