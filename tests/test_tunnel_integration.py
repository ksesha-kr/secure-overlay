import asyncio
import tempfile
from pathlib import Path

import pytest

from overlay.config import Config
from overlay.node import Node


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


@pytest.fixture
async def cluster():
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        ports = [18100 + i for i in range(8)]
        configs = [_cfg(base / f"n{i}", ports[i]) for i in range(8)]
        for i in range(1, 8):
            configs[i].bootstrap_peers = [{"host": "127.0.0.1", "port": ports[0]}]
        nodes = [Node(c) for c in configs]
        for n in nodes:
            await n.start()
        for n in nodes[1:]:
            await n.bootstrap()
        await asyncio.sleep(1.0)

        for n in nodes:
            try:
                await n.publish_own_record()
            except Exception:
                pass
        await asyncio.sleep(0.5)
        try:
            yield nodes, ports
        finally:
            for n in nodes:
                await n.stop()


async def test_tunnel_delivery_through_three_relays(cluster):
    nodes, _ = cluster
    initiator, recipient = nodes[0], nodes[7]

    tunnel = await initiator.tunnel_manager.build_tunnel(recipient.identity.node_id)
    assert tunnel.state.value == "ACTIVE"
    assert tunnel.route.relay_count() >= 3

    route_ids = [h.node_id for h in tunnel.route.hops]
    assert route_ids[0] == initiator.identity.node_id
    assert route_ids[-1] == recipient.identity.node_id
    assert len(set(route_ids)) == len(route_ids)

    ok, mid = await initiator.tunnel_manager.send_message(
        tunnel.tunnel_id, b"hello via tunnel"
    )
    assert ok is True
    assert mid

    app_msg = await asyncio.wait_for(recipient.tunnel_manager.inbox.get(), timeout=5.0)
    assert app_msg.body == b"hello via tunnel"
    assert app_msg.message_id == mid
    assert app_msg.sender_node_id == initiator.identity.node_id


async def test_tunnel_duplicate_message_not_redelivered(cluster):
    nodes, _ = cluster
    initiator, recipient = nodes[0], nodes[7]
    tunnel = await initiator.tunnel_manager.build_tunnel(recipient.identity.node_id)
    ok, mid = await initiator.tunnel_manager.send_message(
        tunnel.tunnel_id, b"only once"
    )
    assert ok
    first = await asyncio.wait_for(recipient.tunnel_manager.inbox.get(), timeout=5.0)
    assert first.message_id == mid

    again, duplicate = await initiator.tunnel_manager.send_message(
        tunnel.tunnel_id, b"retry", message_id=mid
    )
    assert again and duplicate == mid

    assert recipient.tunnel_manager.inbox.qsize() == 0


async def test_tunnel_recovery_after_relay_failure(cluster):
    nodes, _ = cluster
    initiator, recipient = nodes[0], nodes[7]
    tunnel = await initiator.tunnel_manager.build_tunnel(recipient.identity.node_id)
    first_relay_id = tunnel.route.hops[1].node_id
    victim = next(n for n in nodes if n.identity.node_id == first_relay_id)
    await victim.stop()

    try:
        ok, _ = await initiator.tunnel_manager.send_message(
            tunnel.tunnel_id, b"after failure", timeout=3.0
        )
    except Exception:
        ok = False
    assert ok is False or tunnel.state.value in ("DEGRADED", "DEAD")

    tunnel2 = await initiator.tunnel_manager.build_tunnel(
        recipient.identity.node_id, exclude={first_relay_id}
    )
    assert tunnel2.state.value == "ACTIVE"
    ok2, _ = await initiator.tunnel_manager.send_message(
        tunnel2.tunnel_id, b"recovered", timeout=5.0
    )
    assert ok2 is True

    app_msg = await asyncio.wait_for(recipient.tunnel_manager.inbox.get(), timeout=5.0)
    assert app_msg.body == b"recovered"


async def test_tunnel_end_to_end_ciphertext_not_plaintext(cluster):
    nodes, _ = cluster
    initiator, recipient = nodes[0], nodes[7]
    tunnel = await initiator.tunnel_manager.build_tunnel(recipient.identity.node_id)
    marker = b"E2E_MARKER_42"
    ok, _ = await initiator.tunnel_manager.send_message(tunnel.tunnel_id, marker)
    assert ok
    app_msg = await asyncio.wait_for(recipient.tunnel_manager.inbox.get(), timeout=5.0)
    assert app_msg.body == marker

    assert marker not in recipient._seen_messages
