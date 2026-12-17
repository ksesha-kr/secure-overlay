from __future__ import annotations

import enum
import secrets
import time
from dataclasses import dataclass, field

from .kbucket import Contact, xor_distance


MIN_RELAYS_ADVANCED = 3
MAX_HOPS_DEFAULT = 8
TUNNEL_TTL_DEFAULT = 300


class TunnelState(str, enum.Enum):
    BUILDING = "BUILDING"
    ACTIVE = "ACTIVE"
    DEGRADED = "DEGRADED"
    CLOSING = "CLOSING"
    DEAD = "DEAD"


@dataclass
class TunnelHop:
    node_id: bytes
    host: str
    port: int
    public_key: bytes

    def to_contact(self) -> Contact:
        return Contact(
            node_id=self.node_id,
            host=self.host,
            port=self.port,
            public_key=self.public_key,
        )


@dataclass
class TunnelRoute:
    tunnel_id: bytes
    hops: list[TunnelHop]
    initiator_id: bytes
    recipient_id: bytes
    created_at: float
    ttl_seconds: int
    max_hops: int

    def relay_count(self) -> int:
        return max(0, len(self.hops) - 2)

    def next_hop(self, current_node_id: bytes) -> TunnelHop | None:
        for i, h in enumerate(self.hops):
            if h.node_id == current_node_id:
                return self.hops[i + 1] if i + 1 < len(self.hops) else None
        return None

    def prev_hop(self, current_node_id: bytes) -> TunnelHop | None:
        for i, h in enumerate(self.hops):
            if h.node_id == current_node_id:
                return self.hops[i - 1] if i > 0 else None
        return None

    def is_recipient(self, node_id: bytes) -> bool:
        return node_id == self.recipient_id

    def is_initiator(self, node_id: bytes) -> bool:
        return node_id == self.initiator_id

    def validate(self) -> None:
        if len(self.hops) < 2:
            raise ValueError("tunnel needs initiator and recipient")
        if self.relay_count() < MIN_RELAYS_ADVANCED:
            raise ValueError(
                f"tunnel needs >= {MIN_RELAYS_ADVANCED} relays, "
                f"got {self.relay_count()}"
            )
        if len(self.hops) > self.max_hops:
            raise ValueError("max_hops exceeded")

        ids = [h.node_id for h in self.hops]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate nodes in route")

        if self.hops[0].node_id != self.initiator_id:
            raise ValueError("first hop must be initiator")
        if self.hops[-1].node_id != self.recipient_id:
            raise ValueError("last hop must be recipient")


@dataclass
class TunnelStats:
    build_started_at: float
    build_finished_at: float | None = None
    data_sent: int = 0
    data_acked: int = 0
    failures: int = 0
    rebuilds: int = 0

    def build_duration_ms(self) -> float:
        if self.build_finished_at is None:
            return -1.0
        return (self.build_finished_at - self.build_started_at) * 1000.0


class Tunnel:
    def __init__(self, route: TunnelRoute):
        self.route = route
        self.state = TunnelState.BUILDING
        self.stats = TunnelStats(build_started_at=time.time())
        self.last_error: str = ""

        self._processed_messages: dict[bytes, float] = {}

    @property
    def tunnel_id(self) -> bytes:
        return self.route.tunnel_id

    def mark_active(self) -> None:
        self.state = TunnelState.ACTIVE
        self.stats.build_finished_at = time.time()

    def mark_degraded(self, reason: str) -> None:
        self.state = TunnelState.DEGRADED
        self.last_error = reason
        self.stats.failures += 1

    def mark_closing(self) -> None:
        self.state = TunnelState.CLOSING

    def mark_dead(self, reason: str) -> None:
        self.state = TunnelState.DEAD
        self.last_error = reason

    def is_message_processed(self, message_id: bytes) -> bool:
        return message_id in self._processed_messages

    def mark_message_processed(self, message_id: bytes) -> None:
        self._processed_messages[message_id] = time.time()


def build_route_from_candidates(
    initiator: TunnelHop,
    recipient: TunnelHop,
    candidates: list[Contact],
    min_relays: int = MIN_RELAYS_ADVANCED,
    max_hops: int = MAX_HOPS_DEFAULT,
    ttl_seconds: int = TUNNEL_TTL_DEFAULT,
) -> TunnelRoute:
    pool = [
        c
        for c in candidates
        if c.node_id != initiator.node_id and c.node_id != recipient.node_id
    ]

    pool.sort(key=lambda c: xor_distance(c.node_id, recipient.node_id))

    needed = min_relays
    if len(pool) < needed:
        raise ValueError(f"not enough relays: need {needed}, have {len(pool)}")
    if needed + 2 > max_hops:
        raise ValueError("max_hops too small for requested relays")

    chosen = pool[:needed]
    hops = (
        [initiator]
        + [
            TunnelHop(
                node_id=c.node_id,
                host=c.host,
                port=c.port,
                public_key=c.public_key,
            )
            for c in chosen
        ]
        + [recipient]
    )

    route = TunnelRoute(
        tunnel_id=secrets.token_bytes(16),
        hops=hops,
        initiator_id=initiator.node_id,
        recipient_id=recipient.node_id,
        created_at=time.time(),
        ttl_seconds=ttl_seconds,
        max_hops=max_hops,
    )
    route.validate()
    return route
