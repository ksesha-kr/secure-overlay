import argparse
import asyncio
import csv
import json
import logging
import signal
import sys
import time
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from overlay.config import Config
from overlay.node import Node

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
log = logging.getLogger("run_network")


def load_base(base_path: Path) -> dict:
    with open(base_path) as f:
        return yaml.safe_load(f)


def build_bootstrap_peers(
    scheme: str,
    n: int,
    ports: list[int],
    seed_index: int = 0,
    seeds: list[int] | None = None,
) -> list[list[dict]]:
    peers = [[] for _ in range(n)]
    if scheme == "star":
        for i in range(n):
            if i != seed_index:
                peers[i] = [{"host": "127.0.0.1", "port": ports[seed_index]}]
    elif scheme == "ring":
        for i in range(n):
            prev = (i - 1) % n
            peers[i] = [{"host": "127.0.0.1", "port": ports[prev]}]
    elif scheme == "tree":
        for i in range(1, n):
            parent = (i - 1) // 2
            peers[i] = [{"host": "127.0.0.1", "port": ports[parent]}]
    elif scheme == "multi_seed":
        seeds = seeds or [0, n // 2]
        for i in range(n):
            if i in seeds:
                peers[i] = [
                    {"host": "127.0.0.1", "port": ports[j]} for j in seeds if j != i
                ]
                continue
            seed = seeds[i % len(seeds)]
            peers[i] = [{"host": "127.0.0.1", "port": ports[seed]}]
    else:
        raise ValueError(f"unknown scheme {scheme}")
    return peers


async def run_lookup_experiments(nodes, results_dir: Path, count: int = 30):
    rows = []
    for i in range(count):
        init_idx = i % len(nodes)
        init_node = nodes[init_idx]
        known_ids = {c.node_id for c in init_node.routing_table.all_contacts()}
        candidates = [
            n
            for n in nodes
            if n.identity.node_id not in known_ids
            and n.identity.node_id != init_node.identity.node_id
        ]
        if not candidates:
            log.warning("lookup %d: no absent target, skip", i)
            continue
        target = candidates[i % len(candidates)]

        start = time.time()
        try:
            result = await init_node.find_node(target.identity.node_id)
        except Exception as exc:
            log.warning("lookup %d failed: %s", i, exc)
            rows.append(
                {
                    "lookup_id": i,
                    "initiator": init_node.identity.node_id.hex(),
                    "target": target.identity.node_id.hex(),
                    "found": False,
                    "result_count": 0,
                    "duration_ms": 0,
                    "target_absent_before": True,
                    "error": str(exc),
                }
            )
            continue
        duration_ms = (time.time() - start) * 1000

        found = any(c.node_id == target.identity.node_id for c in result)
        rows.append(
            {
                "lookup_id": i,
                "initiator": init_node.identity.node_id.hex(),
                "target": target.identity.node_id.hex(),
                "found": found,
                "result_count": len(result),
                "duration_ms": round(duration_ms, 1),
                "target_absent_before": True,
                "error": "",
            }
        )
        log.info(
            "lookup %d: init=%s target=%s found=%s dur=%.1fms",
            i,
            init_node.identity.node_id.hex()[:8],
            target.identity.node_id.hex()[:8],
            found,
            duration_ms,
        )

    out = results_dir / "lookups.csv"
    if rows:
        with open(out, "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            writer.writeheader()
            writer.writerows(rows)
    log.info("lookups written to %s", out)
    return rows


async def run_failure_scenarios(nodes, results_dir):
    from advanced import exercise
    import random

    row = {"seed": 0}
    await exercise(nodes, row, random.Random(0))
    (results_dir / "failures.json").write_text(json.dumps(row, indent=2))


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--base", type=Path, default=Path("config/base.yaml"))
    parser.add_argument(
        "--duration", type=float, default=0, help="0 = работать до Ctrl+C"
    )
    parser.add_argument(
        "--lookups",
        type=int,
        default=0,
        help="сколько lookup прогнать после сходимости",
    )
    parser.add_argument(
        "--failures", action="store_true", help="прогнать сценарии отказов"
    )
    parser.add_argument("--results-dir", type=Path, default=None)
    args = parser.parse_args()

    base = load_base(args.base)
    with open(args.config) as f:
        scheme_cfg = yaml.safe_load(f)
    boot = scheme_cfg["bootstrap"]
    n = boot["n"]
    scheme = boot["scheme"]

    ports = [base["listen_port_base"] + i for i in range(n)]
    peers = build_bootstrap_peers(
        scheme,
        n,
        ports,
        seed_index=boot.get("seed_index", 0),
        seeds=boot.get("seeds"),
    )

    timestamp = time.strftime("%Y%m%d_%H%M%S")
    results_dir = args.results_dir or (
        Path(base["results_dir_base"]) / f"{scheme}_{timestamp}"
    )
    results_dir.mkdir(parents=True, exist_ok=True)

    manifest = {
        "scheme": scheme,
        "n": n,
        "k": base["k_bucket_size"],
        "alpha": base["alpha"],
        "r": base["replication_factor"],
        "timestamp": timestamp,
        "config": str(args.config),
        "ports": ports,
        "lookups": args.lookups,
        "failures": args.failures,
    }
    (results_dir / "manifest.json").write_text(json.dumps(manifest, indent=2))

    nodes: list[Node] = []
    for i in range(n):
        cfg = Config(
            state_dir=Path(base["state_dir_base"]) / f"{scheme}_n{i}",
            listen_host="127.0.0.1",
            listen_port=ports[i],
            bootstrap_peers=peers[i],
            k_bucket_size=base["k_bucket_size"],
            alpha=base["alpha"],
            replication_factor=base["replication_factor"],
            require_secure_channel=base["require_secure_channel"],
        )
        nodes.append(Node(cfg))

    for i, node in enumerate(nodes):
        await node.start()
        log.info("node%d started on port %d", i, ports[i])

    await asyncio.sleep(0.5)
    for i, node in enumerate(nodes):
        if peers[i]:
            try:
                await node.bootstrap()
                log.info("node%d bootstrapped", i)
            except Exception as exc:
                log.warning("node%d bootstrap failed: %s", i, exc)

    log.info("waiting for convergence (10s)...")
    await asyncio.sleep(10.0)

    tables = {}
    for i, node in enumerate(nodes):
        tables[f"n{i}"] = {
            "node_id": node.identity.node_id.hex(),
            "contacts": [
                {"node_id": c.node_id.hex(), "host": c.host, "port": c.port}
                for c in node.routing_table.all_contacts()
            ],
            "bucket_sizes": [len(b) for b in node.routing_table.buckets if len(b) > 0],
        }
    (results_dir / "routing_tables.json").write_text(json.dumps(tables, indent=2))
    log.info("routing tables -> %s", results_dir / "routing_tables.json")

    for i, node in enumerate(nodes):
        try:
            await node.publish_own_record()
        except Exception as exc:
            log.warning("node%d publish failed: %s", i, exc)
    await asyncio.sleep(2.0)

    if args.lookups > 0:
        await run_lookup_experiments(nodes, results_dir, args.lookups)

    if args.failures:
        await run_failure_scenarios(nodes, results_dir)

    if args.duration > 0:
        log.info("running for %.0fs...", args.duration)
        await asyncio.sleep(args.duration)
    else:
        log.info("running until Ctrl+C...")
        stop = asyncio.Event()
        loop = asyncio.get_event_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, stop.set)
            except NotImplementedError:
                pass
        await stop.wait()

    for node in nodes:
        try:
            await node.stop()
        except Exception:
            pass
    log.info("all nodes stopped, results in %s", results_dir)


if __name__ == "__main__":
    asyncio.run(main())
