from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field

from .records import NodeRecord, RecordError

log = logging.getLogger("overlay.storage")


@dataclass
class StoredEntry:
    key: bytes
    record: NodeRecord
    stored_at: float


class RecordStorage:
    def __init__(self):
        self._entries: dict[bytes, StoredEntry] = {}

        self._owner_seq: dict[bytes, int] = {}
        self._lock = asyncio.Lock()

    async def put(self, key: bytes, record: NodeRecord) -> bool:
        try:
            record.validate()
        except RecordError as exc:
            log.info("reject record key=%s: %s", key.hex()[:16], exc)
            return False

        async with self._lock:
            prev = self._entries.get(key)

            if prev is not None and not prev.record.is_expired():
                if record.sequence_number < prev.record.sequence_number:
                    log.info(
                        "reject rollback key=%s: seq %d < %d",
                        key.hex()[:16],
                        record.sequence_number,
                        prev.record.sequence_number,
                    )
                    return False
                if record.sequence_number == prev.record.sequence_number:
                    return True

            owner_seq = self._owner_seq.get(record.node_id, 0)
            if record.sequence_number < owner_seq:
                log.info(
                    "reject owner-rollback owner=%s: seq %d < %d",
                    record.node_id.hex()[:16],
                    record.sequence_number,
                    owner_seq,
                )
                return False

            self._entries[key] = StoredEntry(
                key=key, record=record, stored_at=time.time()
            )
            self._owner_seq[record.node_id] = max(owner_seq, record.sequence_number)
            log.info(
                "stored key=%s seq=%d owner=%s ttl=%ds",
                key.hex()[:16],
                record.sequence_number,
                record.node_id.hex()[:16],
                record.expires_at - int(time.time()),
            )
            return True

    async def get(self, key: bytes) -> NodeRecord | None:
        async with self._lock:
            e = self._entries.get(key)
            if e is None:
                return None
            if e.record.is_expired():
                del self._entries[key]
                return None
            return e.record

    async def delete(self, key: bytes) -> None:
        async with self._lock:
            self._entries.pop(key, None)

    async def purge_expired(self) -> int:
        now = time.time()
        async with self._lock:
            expired = [
                k for k, e in self._entries.items() if e.record.expires_at <= now
            ]
            for k in expired:
                del self._entries[k]
        if expired:
            log.info("purged %d expired records", len(expired))
        return len(expired)

    async def all_entries(self) -> list[StoredEntry]:
        async with self._lock:
            return list(self._entries.values())

    def size(self) -> int:
        return len(self._entries)
