import argparse, asyncio, tempfile, logging, hashlib
from pathlib import Path
from overlay.config import Config
from overlay.node import Node
from overlay.pool import Pool
from overlay.files import LIMIT


async def demo():
    parser = argparse.ArgumentParser()
    parser.add_argument("--file", type=Path)
    parser.add_argument("--text", default="Проверка доставки")
    parser.add_argument("--strategy", choices=["random", "ranked"], default="ranked")
    args = parser.parse_args()
    logging.disable(logging.INFO)
    with tempfile.TemporaryDirectory() as tmp:
        nodes = [
            Node(
                Config(
                    state_dir=Path(tmp) / str(i),
                    listen_host="127.0.0.1",
                    listen_port=19600 + i,
                    bootstrap_peers=[dict(host="127.0.0.1", port=19600)] if i else [],
                )
            )
            for i in range(12)
        ]
        try:
            for n in nodes:
                await n.start()
            for n in nodes:
                await n.bootstrap()
            a = max(nodes[:-1], key=lambda n: n.routing_table.contact_count())
            b = nodes[-1]
            if not await b.publish_own_record():
                raise RuntimeError("record publication failed")
            pool = Pool(a, b.identity.node_id)
            await pool.measure()
            await pool.prepare(args.strategy)
            for path in pool.paths:
                print(" → ".join(str(h.port) for h in path.route.hops))
            if args.file:
                with args.file.open("rb") as f:
                    data = f.read(LIMIT + 1)
                Path("runs").mkdir(exist_ok=True)
                b.tunnel_manager.files.root = Path(tempfile.mkdtemp(dir="runs"))
                await pool.send_file(args.file.name, data)
                result = b.tunnel_manager.files.root / args.file.name
                if result.read_bytes() != data:
                    raise RuntimeError("file differs")
                print(result, hashlib.sha256(data).hexdigest())
            else:
                mid = await pool.send(args.text.encode())
                msg = await asyncio.wait_for(b.tunnel_manager.inbox.get(), 2)
                if mid != msg.message_id or msg.body != args.text.encode():
                    raise RuntimeError("message differs")
                print(mid.hex(), msg.body.decode())
        finally:
            for n in nodes:
                await n.stop()


if __name__ == "__main__":
    asyncio.run(demo())
