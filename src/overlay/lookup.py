from __future__ import annotations

import asyncio
import logging
import secrets
import time
from dataclasses import dataclass, field

from .kbucket import Contact, xor_distance

log = logging.getLogger("overlay.lookup")


@dataclass
class LookupStats:
    lookup_id: str
    initiator_id: bytes
    target_id: bytes
    rpc_count: int = 0
    iterations: int = 0
    timeouts: int = 0
    errors: int = 0
    queried_by_iteration: list[list[str]] = field(default_factory=list)
    result_ids: list[str] = field(default_factory=list)
    duration_ms: float = 0.0
    success: bool = False


FindNodeRpc = "Callable[[Contact, bytes], Awaitable[list[Contact] | None]]"


class IterativeLookup:
    def __init__(
        self,
        owner_id: bytes,
        find_node_rpc,
        alpha: int = 3,
        k: int = 4,
        rpc_timeout: float = 3.0,
    ):
        self.owner_id = owner_id
        self.find_node_rpc = find_node_rpc
        self.alpha = alpha
        self.k = k
        self.rpc_timeout = rpc_timeout

    async def lookup(
        self,
        target_id: bytes,
        initial_contacts: list[Contact],
    ) -> tuple[list[Contact], LookupStats]:
        lookup_id = secrets.token_hex(8)
        stats = LookupStats(
            lookup_id=lookup_id,
            initiator_id=self.owner_id,
            target_id=target_id,
        )
        t0 = time.monotonic()

        known: dict[bytes, Contact] = {c.node_id: c for c in initial_contacts}

        queried: set[bytes] = set()

        responded: dict[bytes, Contact] = {}

        iteration = 0
        while True:
            iteration += 1

            candidates = sorted(
                (c for c in known.values() if c.node_id not in queried),
                key=lambda c: xor_distance(c.node_id, target_id),
            )[: self.alpha]

            if not candidates:
                break

            stats.iterations = iteration

            stats.queried_by_iteration.append(
                [c.node_id.hex()[:16] for c in candidates]
            )

            tasks = []
            for c in candidates:
                queried.add(c.node_id)
                stats.rpc_count += 1
                tasks.append(self._query(c, target_id, stats))

            results = await asyncio.gather(*tasks, return_exceptions=True)

            progress = False
            for c, res in zip(candidates, results):
                if isinstance(res, Exception):
                    stats.errors += 1
                    log.warning(
                        "lookup %s: RPC to %s failed: %s",
                        lookup_id,
                        c.node_id.hex()[:16],
                        res,
                    )
                    continue
                if res is None:
                    stats.timeouts += 1
                    continue

                responded[c.node_id] = c
                for nc in res:
                    if nc.node_id not in known and nc.node_id != self.owner_id:
                        known[nc.node_id] = nc
                        progress = True

            if target_id in responded:
                break

            if not progress and all(
                c.node_id in queried
                for c in sorted(
                    known.values(), key=lambda c: xor_distance(c.node_id, target_id)
                )[: self.k]
            ):
                break

        pool = responded
        result = sorted(
            pool.values(),
            key=lambda c: xor_distance(c.node_id, target_id),
        )[: self.k]

        stats.result_ids = [c.node_id.hex()[:16] for c in result]
        stats.duration_ms = (time.monotonic() - t0) * 1000.0
        stats.success = any(c.node_id == target_id for c in result)
        return result, stats

    async def _query(self, contact: Contact, target_id: bytes, stats: LookupStats):
        try:
            return await asyncio.wait_for(
                self.find_node_rpc(contact, target_id),
                timeout=self.rpc_timeout,
            )
        except asyncio.TimeoutError:
            return None
