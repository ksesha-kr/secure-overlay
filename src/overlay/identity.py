import hashlib
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives import serialization


def canonical_encode_public_key(pub: Ed25519PublicKey) -> bytes:
    return pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def compute_node_id(public_key_bytes: bytes) -> bytes:
    return hashlib.sha256(public_key_bytes).digest()


class Identity:
    def __init__(self, private_key: Ed25519PrivateKey):
        self._private_key = private_key
        self.public_key = private_key.public_key()
        self.public_key_bytes = canonical_encode_public_key(self.public_key)
        self.node_id = compute_node_id(self.public_key_bytes)

    @classmethod
    def load_or_create(cls, state_dir: Path) -> "Identity":
        state_dir.mkdir(parents=True, exist_ok=True)
        key_path = state_dir / "identity.key"

        if key_path.exists():
            raw = key_path.read_bytes()
            private_key = Ed25519PrivateKey.from_private_bytes(raw)
        else:
            private_key = Ed25519PrivateKey.generate()
            raw = private_key.private_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PrivateFormat.Raw,
                encryption_algorithm=serialization.NoEncryption(),
            )
            key_path.write_bytes(raw)
            key_path.chmod(0o600)

        return cls(private_key)

    def sign(self, data: bytes) -> bytes:
        return self._private_key.sign(data)

    def verify_peer(self, public_key_bytes: bytes, claimed_node_id: bytes) -> bool:
        expected = compute_node_id(public_key_bytes)
        return expected == claimed_node_id
