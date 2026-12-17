import asyncio, logging, random, hashlib, sys, tempfile, json, time, platform, argparse
from pathlib import Path
from datetime import datetime, timezone
from run_network import Node, Config, build_bootstrap_peers, load_base
from overlay.records import record_key_node

clock = time.perf_counter


def ms(t):
    return round((clock() - t) * 1000, 4)


def nid(n):
    return n.identity.node_id


def contacts(n):
    return [c.node_id for c in n.routing_table.all_contacts()]


def revision():
    h = hashlib.sha256()
    for folder in ("src/overlay", "config"):
        for p in sorted(Path(folder).rglob("*")):
            if p.suffix in (".py", ".yaml"):
                h.update(p.read_bytes())
    h.update(Path(__file__).read_bytes())
    h.update(Path("scripts/advanced.py").read_bytes())
    h.update(Path("scripts/run_network.py").read_bytes())
    return h.hexdigest()


async def trial(scheme, seed, out, extra=False, netem="off"):
    cfg = load_base(Path("config") / (scheme + ".yaml"))["bootstrap"]
    base = load_base(Path("config/base.yaml"))
    if not base["require_secure_channel"]:
        raise ValueError("secure mode required")
    n = cfg["n"]
    ports = list(range(base["listen_port_base"], base["listen_port_base"] + n))
    peers = build_bootstrap_peers(ports=ports, **cfg)
    rng = random.Random(seed)
    row = dict(
        scheme=scheme,
        seed=seed,
        started=datetime.now(timezone.utc).isoformat(),
        clock="perf_counter",
        python=platform.python_version(),
        revision=revision(),
        n=n,
        ports=ports,
        lookup_timeout_s=base["lookup_timeout_s"],
        build_timeout_s=base["build_timeout_s"],
        message_timeout_s=base["message_timeout_s"],
        peers=peers,
        k=base["k_bucket_size"],
        base=base,
        netem=netem,
        rounds=[],
        lookups=[],
    )
    with tempfile.TemporaryDirectory() as tmp:
        start = clock()
        nodes = [
            Node(
                Config.from_mapping(
                    base,
                    state_dir=Path(tmp) / str(i),
                    listen_host="127.0.0.1",
                    listen_port=p,
                    bootstrap_peers=peers[i],
                    k_bucket_size=row["k"],
                    alpha=base["alpha"],
                    replication_factor=base["replication_factor"],
                )
            )
            for i, p in enumerate(ports)
        ]
        row["ids"] = [nid(v).hex() for v in nodes]
        targets = [(i, (i + 9) % n) for i in range(n)]
        try:
            for v in nodes:
                await v.start()
            for v in nodes:
                await v.bootstrap()

            async def probe(i, j):
                ans = await nodes[i].find_node(nid(nodes[j]))
                return any(c.node_id == nid(nodes[j]) for c in ans)

            previous = 0
            good = False
            for r in range(8):
                hits = sum(await asyncio.gather(*(probe(*pair) for pair in targets)))
                total = sum(len(contacts(v)) for v in nodes)
                row["rounds"].append(
                    dict(hits=hits, contacts=total, elapsed_ms=ms(start))
                )
                if (
                    good
                    and hits >= 0.95 * n
                    and abs(total - previous) <= previous * 0.1
                ):
                    row["cold_ms"] = ms(start)
                    break
                good = hits >= 0.95 * n
                previous = total
            row["tables"] = [[x.hex() for x in contacts(v)] for v in nodes]
            for i in range(30):
                a = nodes[i % n]
                known = contacts(a)
                b = rng.choice([v for v in nodes if v != a and nid(v) not in known])
                t = clock()
                found = await probe(i % n, nodes.index(b))
                s = a.last_lookup
                row["lookups"].append(
                    dict(
                        source=i % n,
                        target=nodes.index(b),
                        known=[x.hex() for x in known],
                        found=found,
                        lookup_ms=ms(t),
                        rpc=s.rpc_count,
                        iterations=s.iterations,
                        queries=s.queried_by_iteration,
                        errors=s.errors,
                        timeouts=s.timeouts,
                    )
                )
            if extra:
                from advanced import exercise

                await exercise(nodes, row, rng)
        finally:
            for v in nodes:
                await v.stop()
            path = out / f"{scheme}-{seed}.json"
            path.write_text(json.dumps(row, indent=1))
            print(
                path,
                row["rounds"][-1],
                sum(x["found"] for x in row["lookups"]),
                flush=True,
            )


async def main():
    p = argparse.ArgumentParser()
    p.add_argument(
        "--out",
        type=Path,
        default=Path("runs") / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%f"),
    )
    p.add_argument("--repeat", type=int, default=5)
    p.add_argument(
        "--schemes", nargs="+", default=["star", "ring", "tree", "multi_seed"]
    )
    p.add_argument("--dht-only", action="store_true")

    a = p.parse_args()
    a.out.mkdir(parents=True, exist_ok=False)
    logging.disable(logging.INFO)
    for scheme in a.schemes:
        for seed in range(a.repeat):
            await trial(scheme, seed, a.out, scheme == "star" and not a.dht_only, "off")


if __name__ == "__main__":
    asyncio.run(main())
