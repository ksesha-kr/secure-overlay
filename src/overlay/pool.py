import asyncio, time, secrets, ipaddress, random
from dataclasses import dataclass
from .tunnel_manager import TunnelError
from .files import packets


@dataclass
class Profile:
    subnet: str
    successes: int = 0
    failures: int = 0
    streak: int = 0
    ema_ok: float = 1.0
    ema_ms: float = 0.0
    last: float = 0.0

    def observe(self, ok, delay):
        self.successes += int(ok)
        self.failures += int(not ok)
        self.streak = 0 if ok else self.streak + 1
        self.ema_ok = 0.75 * self.ema_ok + 0.25 * int(ok)
        self.ema_ms = 0.75 * self.ema_ms + 0.25 * delay if self.last else delay
        self.last = time.time()

    def score(self):
        return self.ema_ok / (1 + self.ema_ms) / (1 + self.streak)


class Pool:
    def __init__(self, node, target, rng=None):
        self.node = node
        self.target = target
        self.rng = rng or random.SystemRandom()
        self.profiles = {}
        self.paths = []
        self.events = []

    async def measure(self):
        for c in self.node.routing_table.all_contacts():
            if c.node_id == self.target:
                continue
            p = self.profiles.setdefault(
                c.node_id,
                Profile(str(ipaddress.ip_network(c.host + "/24", strict=False))),
            )
            t = time.perf_counter()
            ok = await self.node.transport._ping_check(c)
            p.observe(ok, 1000 * (time.perf_counter() - t))

    async def prepare(self, strategy="ranked", count=None, relays=None):
        cfg = self.node.config
        count = count or cfg.pool_size
        relays = relays or cfg.min_relays
        used = {
            k: 0
            for k, p in self.profiles.items()
            if not p.streak and self.node.routing_table.get(k)
        }
        for path in self.paths:
            for h in path.route.hops[1:-1]:
                if h.node_id in used:
                    used[h.node_id] += 1
        while len(self.paths) < count:
            order = list(used)
            self.rng.shuffle(order)
            if strategy == "ranked":
                order.sort(key=lambda k: -self.profiles[k].score())
            order.sort(key=used.get)
            chosen = order[:relays]
            if len(chosen) < relays:
                raise TunnelError("not enough reachable peers")
            path = await self.node.tunnel_manager.build_tunnel(
                self.target,
                min_relays=relays,
                selected=set(chosen),
                build_timeout=cfg.build_timeout_s,
                ttl_seconds=cfg.tunnel_ttl_s,
            )
            self.paths.append(path)
            for k in chosen:
                used[k] += 1

    async def replenish(self):
        await self.measure()
        await self.prepare()

    async def send(self, data, timeout=None):
        timeout = timeout or self.node.config.message_timeout_s
        mid = secrets.token_bytes(16)
        t = time.perf_counter()
        while self.paths:
            path = self.paths[0]
            try:
                async with asyncio.timeout(timeout):
                    ok, _ = await self.node.tunnel_manager.send_message(
                        path.tunnel_id, data, message_id=mid, timeout=timeout
                    )
                if ok:
                    return mid
            except (OSError, TimeoutError, TunnelError, EOFError):
                pass
            path.mark_degraded("delivery failed")
            self.paths.pop(0)
            detect = (time.perf_counter() - t) * 1000
            self.events.append(
                dict(
                    failed=path.tunnel_id.hex(),
                    detect_ms=detect,
                    next=self.paths[0].tunnel_id.hex() if self.paths else None,
                    switch_ms=(time.perf_counter() - t) * 1000 - detect,
                )
            )
        raise TunnelError("no active route")

    async def send_file(self, name, data, limit=None):
        limit = limit or self.node.config.max_file_bytes
        for packet in packets(name, data, limit):
            await self.send(packet)
