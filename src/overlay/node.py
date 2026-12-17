import asyncio
import logging
import secrets
import time
from pathlib import Path

from .config import Config, load_config
from .identity import Identity
from .transport import Transport
from .kbucket import RoutingTable, Contact
from .lookup import IterativeLookup
from .storage import RecordStorage
from .records import (
    NodeRecord,
    RecordError,
    REPUBLISH_INTERVAL,
    record_key_node,
    record_key_alias,
    normalize_alias,
)
from .replication import replicate_store, lookup_value
from .tunnel_manager import TunnelManager

log = logging.getLogger("overlay.node")


class Node:
    def __init__(self, config: Config):
        self.config = config
        self.identity = Identity.load_or_create(config.state_dir)
        self.routing_table = RoutingTable(
            self.identity.node_id,
            k=config.k_bucket_size,
            bits=config.node_id_bits,
        )
        self.storage = RecordStorage()
        self.tunnel_manager = TunnelManager(self)
        self.transport = Transport(
            self.identity,
            config.listen_host,
            config.listen_port,
            routing_table=self.routing_table,
            storage=self.storage,
            k=config.k_bucket_size,
            advertised_host=config.listen_host,
            advertised_port=config.listen_port,
            require_secure_channel=config.require_secure_channel,
            tunnel_manager=self.tunnel_manager,
        )
        self._seen_messages: set[tuple[bytes, bytes]] = set()
        self._e2e_sessions: dict = {}
        self._seq = 0
        self._bg_tasks: list[asyncio.Task] = []

    async def start(self):
        log.info(
            "node_id=%s (public_key=%s...)",
            self.identity.node_id.hex(),
            self.identity.public_key_bytes.hex()[:16],
        )
        await self.transport.start()
        self._bg_tasks.append(
            asyncio.create_task(self._purge_loop(self.config.purge_interval))
        )
        self._bg_tasks.append(
            asyncio.create_task(self._refresh_loop(self.config.refresh_interval))
        )
        self._bg_tasks.append(
            asyncio.create_task(self._republish_loop(self.config.republish_interval))
        )

    async def stop(self):
        for t in self._bg_tasks:
            t.cancel()
        for t in self._bg_tasks:
            try:
                await t
            except (asyncio.CancelledError, Exception):
                pass
        self._bg_tasks.clear()
        await self.transport.stop()

    async def find_node(self, target_id: bytes) -> list[Contact]:
        lookup = IterativeLookup(
            owner_id=self.identity.node_id,
            find_node_rpc=self.transport.send_find_node,
            rpc_timeout=self.config.lookup_timeout_s,
            alpha=self.config.alpha,
            k=self.config.k_bucket_size,
        )
        initial = self.routing_table.closest(target_id, self.config.k_bucket_size)
        result, stats = await lookup.lookup(target_id, initial)
        for contact in result:
            await self.routing_table.add_contact(contact)
        self.last_lookup = stats
        log.info(
            "lookup %s: target=%s rpc=%d iter=%d success=%s duration=%.1fms result=%s",
            stats.lookup_id,
            target_id.hex()[:16],
            stats.rpc_count,
            stats.iterations,
            stats.success,
            stats.duration_ms,
            stats.result_ids,
        )
        return result

    async def bootstrap(self):
        for peer in self.config.bootstrap_peers:
            host, port = peer["host"], peer["port"]
            try:
                pong = await self.transport.send_ping(host, port)
                contact = Contact(
                    node_id=pong.node_id,
                    host=host,
                    port=port,
                    public_key=pong.public_key,
                )
                await self.routing_table.add_contact(
                    contact, self.transport._ping_check
                )
                log.info(
                    "bootstrap %s:%d ok, node_id=%s",
                    host,
                    port,
                    pong.node_id.hex()[:16],
                )
                await self.find_node(self.identity.node_id)
            except Exception as exc:
                log.warning("bootstrap %s:%d failed: %s", host, port, exc)

    def _build_own_record(self, ttl: int | None = None) -> NodeRecord:
        if ttl is None:
            ttl = self.config.ttl_default
        self._seq += 1
        now = int(time.time())
        rec = NodeRecord(
            node_id=self.identity.node_id,
            identity_public_key=self.identity.public_key_bytes,
            addresses=[(self.config.listen_host, self.config.listen_port)],
            sequence_number=self._seq,
            issued_at=now,
            expires_at=now + ttl,
            alias=None,
        )
        rec.sign(self.identity._private_key)
        rec.validate()
        return rec

    async def publish_own_record(self, ttl: int | None = None) -> bool:
        rec = self._build_own_record(ttl)
        key = rec.node_key()
        await self.storage.put(key, rec)

        candidates = await self.find_node(key)
        if not candidates:
            candidates = [
                Contact(
                    node_id=c.node_id,
                    host=c.host,
                    port=c.port,
                    public_key=c.public_key,
                )
                for c in self.routing_table.closest(
                    self.identity.node_id, self.config.k_bucket_size
                )
            ]

        result = await replicate_store(
            key,
            rec,
            candidates,
            store_rpc=self.transport.send_store,
            self_node_id=self.identity.node_id,
            replication_factor=self.config.replication_factor,
            min_acks=2,
        )
        log.info(
            "publish_own_record: key=%s acks=%d/%d accepted=%s",
            key.hex()[:16],
            result.acks,
            result.total_targets,
            result.accepted,
        )
        return result.accepted

    async def publish_alias(self, alias: str, ttl: int | None = None) -> bool:
        rec = self._build_own_record(ttl)
        rec.alias = normalize_alias(alias)
        rec.signature = b""
        rec.sign(self.identity._private_key)
        rec.validate()

        key = rec.alias_key()
        assert key is not None
        await self.storage.put(key, rec)

        candidates = await self.find_node(key)
        if not candidates:
            candidates = [
                Contact(
                    node_id=c.node_id,
                    host=c.host,
                    port=c.port,
                    public_key=c.public_key,
                )
                for c in self.routing_table.closest(key, self.config.k_bucket_size)
            ]
        result = await replicate_store(
            key,
            rec,
            candidates,
            store_rpc=self.transport.send_store,
            self_node_id=self.identity.node_id,
            replication_factor=self.config.replication_factor,
            min_acks=2,
        )
        log.info(
            "publish_alias '%s': key=%s acks=%d/%d accepted=%s",
            alias,
            key.hex()[:16],
            result.acks,
            result.total_targets,
            result.accepted,
        )
        return result.accepted

    async def resolve(self, node_id: bytes) -> NodeRecord | None:
        return await self._resolve_key(record_key_node(node_id))

    async def resolve_alias(self, alias: str) -> NodeRecord | None:
        return await self._resolve_key(record_key_alias(alias))

    async def _resolve_key(self, key: bytes) -> NodeRecord | None:
        local = await self.storage.get(key)
        if local is not None:
            return local
        initial = self.routing_table.closest(key, self.config.k_bucket_size)
        if not initial:
            initial = await self.find_node(key)
        rec = await lookup_value(
            key,
            initial,
            find_value_rpc=self.transport.send_find_value,
            self_node_id=self.identity.node_id,
            alpha=self.config.alpha,
        )
        if rec is not None:
            await self.storage.put(key, rec)
        return rec

    async def _purge_loop(self, interval: float = 30.0):
        while True:
            try:
                await asyncio.sleep(interval)
                n = await self.storage.purge_expired()
                if n:
                    log.debug("purge_loop: removed %d expired records", n)
            except asyncio.CancelledError:
                return
            except Exception:
                log.exception("purge_loop error")

    async def _refresh_loop(self, interval: float = 60.0):
        while True:
            try:
                await asyncio.sleep(interval)
                nonempty = [
                    i for i, b in enumerate(self.routing_table.buckets) if len(b) > 0
                ]
                if not nonempty:
                    continue
                for _ in nonempty:
                    rand_id = secrets.token_bytes(self.config.node_id_bits // 8)
                    try:
                        await self.find_node(rand_id)
                    except Exception:
                        pass
            except asyncio.CancelledError:
                return
            except Exception:
                log.exception("refresh_loop error")

    async def _republish_loop(self, interval: float = REPUBLISH_INTERVAL):
        await asyncio.sleep(interval)
        while True:
            try:
                await self.publish_own_record()
            except asyncio.CancelledError:
                return
            except Exception:
                log.exception("republish_loop error")
            try:
                await asyncio.sleep(interval)
            except asyncio.CancelledError:
                return


async def run_node(config_path: Path | None = None):
    config = load_config(config_path)
    node = Node(config)
    await node.start()
    await node.bootstrap()
    await asyncio.Event().wait()
