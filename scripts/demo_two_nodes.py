import asyncio
import logging
import tempfile
from pathlib import Path

from overlay.config import Config
from overlay.node import Node

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)


async def main():
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)

        cfg1 = Config(
            state_dir=base / "node1",
            listen_host="127.0.0.1",
            listen_port=17001,
            bootstrap_peers=[],
            require_secure_channel=False,
        )
        cfg2 = Config(
            state_dir=base / "node2",
            listen_host="127.0.0.1",
            listen_port=17002,
            bootstrap_peers=[{"host": "127.0.0.1", "port": 17001}],
            require_secure_channel=False,
        )

        node1 = Node(cfg1)
        node2 = Node(cfg2)

        await node1.start()
        await node2.start()

        print("\n=== Node1:", node1.identity.node_id.hex())
        print("=== Node2:", node2.identity.node_id.hex())

        print("\n--- Node2 → Node1: PING ---")
        pong = await node2.transport.send_ping("127.0.0.1", 17001)
        print(f"--- PONG received, node_id={pong.node_id.hex()[:16]}... ---")

        assert node1.identity.verify_peer(pong.public_key, pong.node_id), (
            "NodeID mismatch with public key!"
        )
        print("--- Identity check: OK ---")

        await node1.stop()
        await node2.stop()
        print("\n=== Demo complete ===")


if __name__ == "__main__":
    asyncio.run(main())
