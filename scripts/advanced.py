import asyncio, time, hashlib
from dataclasses import asdict
from overlay.pool import Pool
from overlay import framing
from overlay.records import record_key_node


def nid(n):
    return n.identity.node_id


def ms(t):
    return (time.perf_counter() - t) * 1000


def check(ok):
    if not ok:
        raise RuntimeError("acceptance condition failed")


async def exercise(nodes, row, rng):
    a = max(nodes[1:], key=lambda v: v.routing_table.contact_count())
    b = next(v for v in reversed(nodes) if v != a)
    ids = {nid(v): v for v in nodes}
    check(await b.publish_own_record())
    key = record_key_node(nid(b))
    holders = [v for v in nodes if v != b and await v.storage.get(key)]
    row["holders"] = [nodes.index(v) for v in holders]
    check(len(holders) >= 3)
    check(await a.resolve(nid(b)))
    pool = Pool(a, nid(b), rng)
    await pool.measure()
    row["source"] = nodes.index(a)
    row["recipient"] = nodes.index(b)
    row["profiles"] = {k.hex(): asdict(v) for k, v in pool.profiles.items()}
    row["paths"] = []
    row["messages"] = []
    row["files"] = []

    async def deliver(p, body):
        t = time.perf_counter()
        mid = await p.send(body)
        app = await asyncio.wait_for(b.tunnel_manager.inbox.get(), 2)
        check(
            app.body == body and app.message_id == mid and app.sender_node_id == nid(a)
        )
        return ms(t)

    strategies = ["random", "ranked"]
    if row["seed"] % 2:
        strategies.reverse()
    for strategy in strategies:
        p = pool if strategy == "ranked" else Pool(a, nid(b), rng)
        p.profiles = pool.profiles
        await p.prepare(strategy, count=a.config.pool_size if p == pool else 1)
        for path in p.paths:
            row["paths"].append(
                dict(
                    strategy=strategy,
                    id=path.tunnel_id.hex(),
                    route=[nodes.index(ids[h.node_id]) for h in path.route.hops],
                    build_ms=path.stats.build_duration_ms(),
                )
            )
        first = await deliver(p, b"OVERLAY-CONTROL-49327")
        for i in range(6):
            row["messages"].append(
                dict(
                    strategy=strategy,
                    first_ms=first if i == 0 else None,
                    warm_ms=await deliver(p, b"OVERLAY-CONTROL-49327"),
                )
            )
    for size in (16384, 131072):
        data = rng.randbytes(size)
        name = f"example-{size}.bin"
        start = framing.wire_bytes
        t = time.perf_counter()
        await pool.send_file(name, data)
        elapsed = ms(t)
        wire = framing.wire_bytes - start
        check((b.config.state_dir / "received" / name).read_bytes() == data)
        row["files"].append(
            dict(
                size=size,
                sha256=hashlib.sha256(data).hexdigest(),
                duration_ms=elapsed,
                goodput_KiBs=size * 1000 / 1024 / elapsed,
                wire=wire,
                overhead_pct=100 * (1 - size * (a.config.min_relays + 1) / wire),
            )
        )
    victim = ids[pool.paths[0].route.hops[1].node_id]
    await victim.stop()
    row["relay"] = nodes.index(victim)
    row["recovery_ms"] = await deliver(pool, b"after failure")
    row["events"] = pool.events
    check(pool.events)
    await pool.replenish()
    row["profiles_after"] = {k.hex(): asdict(v) for k, v in pool.profiles.items()}
    row["restored"] = [
        [nodes.index(ids[h.node_id]) for h in v.route.hops] for v in pool.paths
    ]
    await victim.start()
    reader, other = [v for v in nodes[1:] if v not in holders + [a, b]][:2]
    check(await reader.resolve(nid(b)))
    victim = next(v for v in holders if v not in (nodes[0], a))
    await victim.stop()
    row["holder_stopped"] = nodes.index(victim)
    row["after_holder"] = bool(await other.resolve(nid(b)))
    check(row["after_holder"])
    await victim.start()
    await nodes[0].stop()
    await other.storage.delete(key)
    row["after_seed"] = bool(await other.resolve(nid(b))) and any(
        c.node_id == nid(b) for c in await other.find_node(nid(b))
    )
    await nodes[0].start()
    target = next(v for v in nodes if v != a and not a.routing_table.get(nid(v)))
    original = a.transport.send_find_node

    async def injected(c, k):
        if "candidate" not in row and c.node_id != nid(target):
            row["candidate"] = nodes.index(ids[c.node_id])
            await ids[c.node_id].stop()
        return await original(c, k)

    a.transport.send_find_node = injected
    try:
        row["after_candidate"] = any(
            c.node_id == nid(target) for c in await a.find_node(nid(target))
        )
        row["candidate_queries"] = a.last_lookup.queried_by_iteration
    finally:
        a.transport.send_find_node = original
