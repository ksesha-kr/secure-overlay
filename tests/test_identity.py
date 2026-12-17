from overlay.identity import Identity, compute_node_id
from pathlib import Path
import tempfile


def test_identity_persistence():
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp)
        id1 = Identity.load_or_create(p)
        id2 = Identity.load_or_create(p)
        assert id1.node_id == id2.node_id
        assert id1.public_key_bytes == id2.public_key_bytes


def test_node_id_derived_from_key():
    with tempfile.TemporaryDirectory() as tmp:
        ident = Identity.load_or_create(Path(tmp))
        expected = compute_node_id(ident.public_key_bytes)
        assert ident.node_id == expected


def test_verify_peer():
    with tempfile.TemporaryDirectory() as tmp:
        ident = Identity.load_or_create(Path(tmp))
        assert ident.verify_peer(ident.public_key_bytes, ident.node_id)
        assert not ident.verify_peer(ident.public_key_bytes, b"\x00" * 32)
