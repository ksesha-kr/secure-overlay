import pytest

from overlay.tunnel import (
    Tunnel,
    TunnelRoute,
    TunnelHop,
    TunnelState,
    build_route_from_candidates,
    MIN_RELAYS_ADVANCED,
    MAX_HOPS_DEFAULT,
    TUNNEL_TTL_DEFAULT,
)
from overlay.kbucket import Contact


def _hop(n: int) -> TunnelHop:
    return TunnelHop(
        node_id=n.to_bytes(32, "big"),
        host="127.0.0.1",
        port=18000 + n,
        public_key=b"\x00" * 32,
    )


def _contact(n: int) -> Contact:
    return Contact(
        node_id=n.to_bytes(32, "big"),
        host="127.0.0.1",
        port=18000 + n,
        public_key=b"\x00" * 32,
    )


def _route(hops: list[TunnelHop], max_hops: int = 10) -> TunnelRoute:
    return TunnelRoute(
        tunnel_id=b"\x00" * 16,
        hops=hops,
        initiator_id=hops[0].node_id,
        recipient_id=hops[-1].node_id,
        created_at=0.0,
        ttl_seconds=TUNNEL_TTL_DEFAULT,
        max_hops=max_hops,
    )


def test_build_route_min_relays():
    initiator = _hop(1)
    recipient = _hop(100)
    candidates = [_contact(i) for i in range(2, 20)]
    route = build_route_from_candidates(initiator, recipient, candidates)
    assert route.relay_count() == MIN_RELAYS_ADVANCED
    route.validate()

    assert route.hops[0].node_id == initiator.node_id
    assert route.hops[-1].node_id == recipient.node_id

    ids = [h.node_id for h in route.hops]
    assert len(ids) == len(set(ids))


def test_build_route_not_enough():
    initiator = _hop(1)
    recipient = _hop(100)
    candidates = [_contact(2)]
    with pytest.raises(ValueError, match="not enough relays"):
        build_route_from_candidates(initiator, recipient, candidates)


def test_build_route_excludes_initiator_and_recipient():
    initiator = _hop(1)
    recipient = _hop(100)
    candidates = [_contact(1), _contact(100)] + [_contact(i) for i in range(2, 10)]
    route = build_route_from_candidates(initiator, recipient, candidates)
    assert initiator.node_id not in [h.node_id for h in route.hops[1:-1]]
    assert recipient.node_id not in [h.node_id for h in route.hops[1:-1]]


def test_build_route_respects_max_hops():
    initiator = _hop(1)
    recipient = _hop(100)
    candidates = [_contact(i) for i in range(2, 20)]
    with pytest.raises(ValueError, match="max_hops too small"):
        build_route_from_candidates(
            initiator,
            recipient,
            candidates,
            min_relays=MIN_RELAYS_ADVANCED,
            max_hops=3,
        )


def test_route_validation_duplicates():
    hops = [_hop(1), _hop(2), _hop(2), _hop(3), _hop(100)]
    route = _route(hops)
    with pytest.raises(ValueError, match="duplicate"):
        route.validate()


def test_route_validation_too_few_relays():
    hops = [_hop(1), _hop(2), _hop(100)]
    route = _route(hops)
    with pytest.raises(ValueError, match="needs >="):
        route.validate()


def test_route_validation_wrong_ends():
    hops = [_hop(1), _hop(2), _hop(3), _hop(4), _hop(100)]
    route = TunnelRoute(
        tunnel_id=b"\x00" * 16,
        hops=hops,
        initiator_id=_hop(99).node_id,
        recipient_id=_hop(100).node_id,
        created_at=0.0,
        ttl_seconds=300,
        max_hops=10,
    )
    with pytest.raises(ValueError, match="first hop must be initiator"):
        route.validate()


def test_route_next_prev():
    hops = [_hop(1), _hop(2), _hop(3), _hop(4), _hop(100)]
    route = _route(hops)
    assert route.next_hop(_hop(1).node_id).node_id == _hop(2).node_id
    assert route.next_hop(_hop(2).node_id).node_id == _hop(3).node_id
    assert route.next_hop(_hop(4).node_id).node_id == _hop(100).node_id
    assert route.next_hop(_hop(100).node_id) is None

    assert route.prev_hop(_hop(1).node_id) is None
    assert route.prev_hop(_hop(2).node_id).node_id == _hop(1).node_id
    assert route.prev_hop(_hop(100).node_id).node_id == _hop(4).node_id

    assert route.next_hop(_hop(77).node_id) is None
    assert route.prev_hop(_hop(77).node_id) is None


def test_tunnel_state_transitions():
    hops = [_hop(1), _hop(2), _hop(3), _hop(4), _hop(100)]
    route = _route(hops)
    t = Tunnel(route)
    assert t.state == TunnelState.BUILDING
    t.mark_active()
    assert t.state == TunnelState.ACTIVE
    assert t.stats.build_finished_at is not None
    t.mark_degraded("relay down")
    assert t.state == TunnelState.DEGRADED
    assert t.stats.failures == 1
    t.mark_dead("give up")
    assert t.state == TunnelState.DEAD


def test_tunnel_dedup_cache():
    hops = [_hop(1), _hop(2), _hop(3), _hop(4), _hop(100)]
    t = Tunnel(_route(hops))
    mid = b"\xab" * 16
    assert not t.is_message_processed(mid)
    t.mark_message_processed(mid)
    assert t.is_message_processed(mid)
