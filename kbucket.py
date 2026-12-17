from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Awaitable

from .identity import compute_node_id


@dataclass
class Contact:
    node_id: bytes
    host: str
    port: int
    public_key: bytes

    def endpoint(self) -> tuple[str, int]:
        return self.host, self.port

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Contact):
            return NotImplemented
        return self.node_id == other.node_id

    def __hash__(self) -> int:
        return hash(self.node_id)


def xor_distance(a: bytes, b: bytes) -> int:
    if len(a) != len(b):
        raise ValueError("ids must have same length")
    return int.from_bytes(bytes(x ^ y for x, y in zip(a, b)), "big")


def bucket_index(owner_id: bytes, contact_id: bytes, bits: int = 256) -> int:
    d = xor_distance(owner_id, contact_id)
    if d == 0:
        return -1
    return d.bit_length() - 1


class KBucket:
    def __init__(self, capacity: int):
        self.capacity = capacity

        self._contacts: list[Contact] = []

    def __len__(self) -> int:
        return len(self._contacts)

    @property
    def contacts(self) -> list[Contact]:
        return list(self._contacts)

    def get(self, node_id: bytes) -> Contact | None:
        for c in self._contacts:
            if c.node_id == node_id:
                return c
        return None

    def touch(self, contact: Contact) -> None:
        existing = self.get(contact.node_id)
        if existing is not None:
            self._contacts.remove(existing)
        self._contacts.insert(0, contact)

    def oldest(self) -> Contact | None:
        return self._contacts[-1] if self._contacts else None

    def is_full(self) -> bool:
        return len(self._contacts) >= self.capacity

    def replace_oldest(self, contact: Contact) -> Contact:
        evicted = self._contacts.pop()
        self._contacts.insert(0, contact)
        return evicted

    def insert(self, contact: Contact) -> bool:
        if self.get(contact.node_id) is not None:
            self.touch(contact)
            return True
        if not self.is_full():
            self._contacts.insert(0, contact)
            return True
        return False


LivenessChecker = Callable[[Contact], Awaitable[bool]]


class RoutingTable:
    def __init__(
        self,
        owner_id: bytes,
        k: int = 4,
        bits: int = 256,
    ):
        self.owner_id = owner_id
        self.k = k
        self.bits = bits
        self.buckets: list[KBucket] = [KBucket(k) for _ in range(bits)]

    def bucket_for(self, node_id: bytes) -> KBucket | None:
        idx = bucket_index(self.owner_id, node_id, self.bits)
        if idx < 0:
            return None
        return self.buckets[idx]

    def get(self, node_id: bytes) -> Contact | None:
        b = self.bucket_for(node_id)
        return b.get(node_id) if b else None

    def all_contacts(self) -> list[Contact]:
        out: list[Contact] = []
        for b in self.buckets:
            out.extend(b.contacts)
        return out

    def contact_count(self) -> int:
        return sum(len(b) for b in self.buckets)

    def closest(self, target_id: bytes, count: int) -> list[Contact]:
        contacts = self.all_contacts()
        contacts.sort(key=lambda c: xor_distance(c.node_id, target_id))
        return contacts[:count]

    async def add_contact(
        self,
        contact: Contact,
        liveness: LivenessChecker | None = None,
    ) -> bool:
        if contact.node_id == self.owner_id:
            return False
        b = self.bucket_for(contact.node_id)
        if b is None:
            return False

        if b.get(contact.node_id) is not None:
            b.touch(contact)
            return True

        if not b.is_full():
            b.insert(contact)
            return True

        oldest = b.oldest()
        assert oldest is not None
        if liveness is None:
            return False
        alive = await liveness(oldest)
        if alive:
            b.touch(oldest)
            return False
        else:
            b.replace_oldest(contact)
            return True
