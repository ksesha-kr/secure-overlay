import asyncio, json, time, sys, tempfile, subprocess, logging
from pathlib import Path
from overlay.config import Config
from overlay.node import Node
from overlay.pool import Pool
import random, hashlib
from datetime import datetime, timezone
from dataclasses import asdict


def check_links(links):

    active = {link["ifname"] for link in links if "UP" in link["flags"]}
    if active != {"lo"}:
        raise RuntimeError(
            f"Expected only lo to be up, got {sorted(active)}. Check network_mode: none"
        )


async def main(root, mode):
    if mode not in ("netem", "restricted"):
        raise ValueError("Expected netem or restricted")
    if not Path("/.dockerenv").exists():
        raise RuntimeError("Run in the isolated lab container")
    check_links(json.loads(subprocess.check_output(["ip", "-j", "link", "show"])))
    started = datetime.now(timezone.utc).isoformat()
    sources = [Path(__file__), *sorted(Path("src/overlay").rglob("*.py"))]
    revision = hashlib.sha256(b"".join(p.read_bytes() for p in sources)).hexdigest()
    seed = 0
    root.mkdir(exist_ok=False, parents=True)
    logging.disable(logging.INFO)
    with tempfile.TemporaryDirectory() as tmp:
        nodes = [
            Node(
                Config(
                    state_dir=Path(tmp) / str(i),
                    listen_host=f"127.0.0.{i + 1}",
                    listen_port=19600 + i,
                    bootstrap_peers=[dict(host="127.0.0.1", port=19600)] if i else [],
                )
            )
            for i in range(12)
        ]

        def ident(v):
            return v.identity.node_id

        for v in nodes:
            await v.start()
        try:
            for v in nodes:
                await v.bootstrap()
            a = max(nodes[:10], key=lambda v: v.routing_table.contact_count())
            b = nodes[-1]
            if not await b.publish_own_record():
                raise RuntimeError("publication")
            pool = Pool(a, ident(b), random.Random(seed))
            await pool.measure()
            await pool.prepare()
            victim = next(
                v for v in nodes if ident(v) == pool.paths[0].route.hops[1].node_id
            )
            report = {
                "mode": mode,
                "started": started,
                "clock": "perf_counter",
                "revision": revision,
                "seed": seed,
                "n": len(nodes),
                "bootstrap": "star",
                "netem_delay_ms": 2 if mode == "netem" else 0,
                "config": {
                    k: v for k, v in asdict(a.config).items() if k != "state_dir"
                },
                "sample_timeout_s": 5,
                "inbox_timeout_s": 2,
                "bootstrap_peers": [v.config.bootstrap_peers for v in nodes],
                "routes": [[h.host for h in p.route.hops] for p in pool.paths],
                "samples": [],
            }

            async def sample(phase):
                start = time.perf_counter()
                mid = await pool.send(b"OVERLAY-CONTROL-49327", timeout=5)
                app = await asyncio.wait_for(b.tunnel_manager.inbox.get(), 2)
                if app.message_id != mid or app.body != b"OVERLAY-CONTROL-49327":
                    raise RuntimeError("delivery")
                report["samples"].append(
                    dict(
                        phase=phase,
                        ms=(time.perf_counter() - start) * 1000,
                        id=mid.hex(),
                    )
                )

            import socket, struct

            with socket.socket(
                socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)
            ) as capture:
                capture.bind(("lo", 0))
                await sample("first")
                capture.setblocking(False)
                with (root / "control.pcap").open("xb") as f:
                    f.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
                    while True:
                        try:
                            packet, addr = capture.recvfrom(262144)
                        except BlockingIOError:
                            break
                        if (
                            addr[2] == socket.PACKET_OUTGOING
                            or packet[12:14] != b"\x08\x00"
                            or packet[23] != 6
                        ):
                            continue
                        off = 14 + (packet[14] & 15) * 4
                        if not any(
                            19600 <= port < 19612
                            for port in struct.unpack_from("!HH", packet, off)
                        ):
                            continue
                        sec, us = divmod(time.time_ns() // 1000, 1000000)
                        f.write(
                            struct.pack("<IIII", sec, us, len(packet), len(packet))
                            + packet
                        )
            for _ in range(5):
                await sample("baseline")
            if mode == "netem":
                subprocess.run(
                    [
                        "tc",
                        "qdisc",
                        "add",
                        "dev",
                        "lo",
                        "root",
                        "netem",
                        "delay",
                        "2ms",
                    ],
                    check=True,
                )
                for _ in range(5):
                    await sample("delay_2ms")
            elif mode == "restricted":
                report["blocked_ip"] = victim.config.listen_host
                subprocess.run(
                    [
                        "ip",
                        "route",
                        "add",
                        "unreachable",
                        victim.config.listen_host + "/32",
                        "table",
                        "local",
                    ],
                    check=True,
                )
                await sample("restricted")
                if not pool.events:
                    raise RuntimeError("no failure observed")
                report["events"] = pool.events
            (root / "lab.json").write_text(json.dumps(report, indent=2))
        finally:
            for v in nodes:
                await v.stop()


if __name__ == "__main__":
    asyncio.run(main(Path(sys.argv[1]), sys.argv[2]))
