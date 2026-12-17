from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field

from .kbucket import Contact, xor_distance
from .records import NodeRecord, RecordError

log = logging.getLogger("overlay.replication")


@dataclass
class StoreResult:
    key: bytes
    total_targets: int
    acks: int
    failed: list[bytes] = field(default_factory=list)
    accepted: bool = False


async def replicate_store(
    key: bytes,
    record: NodeRecord,
    candidates: list[Contact],
    store_rpc,
    self_node_id: bytes,
    replication_factor: int = 3,
    min_acks: int = 2,
) -> StoreResult:

    targets = [c for c in candidates if c.node_id != self_node_id]
    targets.sort(key=lambda c: xor_distance(c.node_id, key))
    targets = targets[:replication_factor]

    result = StoreResult(
        key=key,
        total_targets=len(targets),
        acks=0,
    )
    if not targets:
        log.warning("no targets for STORE key=%s", key.hex()[:16])
        return result

    async def one(c: Contact):
        try:
            ok = await store_rpc(c, key, record)
            return c.node_id, ok, None
        except Exception as exc:
            return c.node_id, False, exc

    outcomes = await asyncio.gather(*(one(c) for c in targets))
    for node_id, ok, exc in outcomes:
        if ok:
            result.acks += 1
        else:
            result.failed.append(node_id)
            if exc:
                log.warning("STORE to %s failed: %s", node_id.hex()[:16], exc)
    result.accepted = result.acks >= min_acks
    log.info(
        "replicate key=%s acks=%d/%d accepted=%s",
        key.hex()[:16],
        result.acks,
        result.total_targets,
        result.accepted,
    )
    return result


async def lookup_value(
    key: bytes,
    initial_candidates: list[Contact],
    find_value_rpc,
    self_node_id: bytes,
    alpha: int = 3,
    rpc_timeout: float = 3.0,
) -> NodeRecord | None:
    known: dict[bytes, Contact] = {
        c.node_id: c for c in initial_candidates if c.node_id != self_node_id
    }
    queried: set[bytes] = set()
    seen_records: list[NodeRecord] = []

    while True:
        batch = sorted(
            (c for c in known.values() if c.node_id not in queried),
            key=lambda c: xor_distance(c.node_id, key),
        )[:alpha]
        if not batch:
            break
        for c in batch:
            queried.add(c.node_id)

        async def one(c: Contact):
            try:
                return await asyncio.wait_for(
                    find_value_rpc(c, key), timeout=rpc_timeout
                )
            except Exception:
                return None, []

        results = await asyncio.gather(*(one(c) for c in batch))
        progress = False
        for rec, contacts in results:
            if rec is not None:
                try:
                    rec.validate()
                except RecordError as exc:
                    log.warning("invalid record from lookup: %s", exc)
                    continue
                if key not in (rec.node_key(), rec.alias_key()):
                    continue
                seen_records.append(rec)
            for nc in contacts:
                if nc.node_id not in known and nc.node_id != self_node_id:
                    known[nc.node_id] = nc
                    progress = True

        if seen_records:
            return max(seen_records, key=lambda r: r.sequence_number)

    return None
