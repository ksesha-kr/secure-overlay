import pytest

from overlay.kbucket import (
    Contact,
    KBucket,
    RoutingTable,
    xor_distance,
    bucket_index,
)


def _id(n: int) -> bytes:
    return n.to_bytes(32, "big")


def test_xor_distance():
    a, b = _id(0), _id(1)
    assert xor_distance(a, b) == 1
    assert xor_distance(a, a) == 0


def test_bucket_index():
    owner = _id(0)

    assert bucket_index(owner, _id(1)) == 0

    assert bucket_index(owner, _id(2)) == 1

    assert bucket_index(owner, _id(4)) == 2

    assert bucket_index(owner, owner) == -1


def test_kbucket_capacity():
    b = KBucket(3)
    for i in range(1, 4):
        assert b.insert(Contact(_id(i), "h", 1, b"\x00" * 32))
    assert len(b) == 3

    assert not b.insert(Contact(_id(100), "h", 1, b"\x00" * 32))
    assert len(b) == 3


def test_kbucket_lru_order():
    b = KBucket(3)
    c1 = Contact(_id(1), "h1", 1, b"\x00" * 32)
    c2 = Contact(_id(2), "h2", 2, b"\x00" * 32)
    c3 = Contact(_id(3), "h3", 3, b"\x00" * 32)
    for c in (c1, c2, c3):
        b.insert(c)

    assert b.contacts[0].node_id == c3.node_id
    assert b.oldest().node_id == c1.node_id

    b.touch(c1)
    assert b.contacts[0].node_id == c1.node_id


def test_kbucket_replace_oldest():
    b = KBucket(2)
    c1 = Contact(_id(1), "h1", 1, b"\x00" * 32)
    c2 = Contact(_id(2), "h2", 2, b"\x00" * 32)
    c3 = Contact(_id(3), "h3", 3, b"\x00" * 32)
    b.insert(c1)
    b.insert(c2)
    evicted = b.replace_oldest(c3)
    assert evicted.node_id == c1.node_id
    assert len(b) == 2
    assert b.contacts[0].node_id == c3.node_id


@pytest.mark.asyncio
async def test_routing_table_add_no_liveness():
    owner = _id(0)
    rt = RoutingTable(owner, k=2)
    c = Contact(_id(1), "h", 1, b"\x00" * 32)
    assert await rt.add_contact(c) is True
    assert rt.contact_count() == 1


@pytest.mark.asyncio
async def test_routing_table_evicts_dead():
    owner = _id(0)
    rt = RoutingTable(owner, k=2)

    async def dead(_):
        return False

    c1 = Contact(_id(9), "h1", 9, b"\x00" * 32)
    c2 = Contact(_id(10), "h2", 10, b"\x00" * 32)
    c3 = Contact(_id(12), "h3", 12, b"\x00" * 32)

    await rt.add_contact(c1)
    await rt.add_contact(c2)
    assert rt.contact_count() == 2

    ok = await rt.add_contact(c3, dead)
    assert ok is True
    assert rt.contact_count() == 2
    assert rt.get(_id(9)) is None
    assert rt.get(_id(12)) is not None


@pytest.mark.asyncio
async def test_routing_table_keeps_alive():
    owner = _id(0)
    rt = RoutingTable(owner, k=2)

    async def alive(_):
        return True

    c1 = Contact(_id(9), "h1", 9, b"\x00" * 32)
    c2 = Contact(_id(10), "h2", 10, b"\x00" * 32)
    c3 = Contact(_id(12), "h3", 12, b"\x00" * 32)

    await rt.add_contact(c1)
    await rt.add_contact(c2)

    ok = await rt.add_contact(c3, alive)
    assert ok is False
    assert rt.contact_count() == 2
    assert rt.get(_id(9)) is not None
    assert rt.get(_id(12)) is None


def test_routing_table_closest():
    owner = _id(0)
    rt = RoutingTable(owner, k=10)
    for i in (1, 3, 5, 100, 200):
        b = rt.bucket_for(_id(i))
        assert b is not None
        b.insert(Contact(_id(i), "h", i, b"\x00" * 32))

    closest = rt.closest(_id(3), 3)
    assert closest[0].node_id == _id(3)

    assert {c.node_id for c in closest} == {_id(1), _id(3), _id(5)}
