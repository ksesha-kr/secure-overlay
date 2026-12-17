import pytest
from pathlib import Path
import tempfile

from overlay.identity import Identity
from overlay.crypto.ake import (
    initiator_start,
    responder_receive_init,
    initiator_finish,
    initiator_confirm,
    responder_finish,
    seal,
    open_,
    AKEError,
)


def _ident():
    with tempfile.TemporaryDirectory() as tmp:
        return Identity.load_or_create(Path(tmp))


def _full_handshake(i_ident, r_ident):
    i_state, hello_init = initiator_start(i_ident)
    r_state, hello_resp = responder_receive_init(r_ident, hello_init)
    initiator_finish(i_state, hello_resp)
    confirm = initiator_confirm(i_state, i_ident)
    responder_finish(r_state, confirm)
    return i_state, r_state


def test_tampered_identity_pk_rejected():
    i, r = _ident(), _ident()
    _, hello_init = initiator_start(i)
    hello_init["identity_pk"] = r.public_key_bytes
    with pytest.raises(AKEError, match="node_id does not match"):
        responder_receive_init(r, hello_init)


def test_node_id_mismatch_rejected():
    i, r = _ident(), _ident()
    _, hello_init = initiator_start(i)
    hello_init["node_id"] = r.node_id
    with pytest.raises(AKEError):
        responder_receive_init(r, hello_init)


def test_tampered_ephemeral_key_rejected():
    i, r = _ident(), _ident()
    i_state, hello_init = initiator_start(i)
    _, hello_resp = responder_receive_init(r, hello_init)
    hello_resp["ephemeral_pk"] = b"\x00" * 32
    with pytest.raises(AKEError, match="signature invalid"):
        initiator_finish(i_state, hello_resp)


def test_bad_responder_signature_rejected():
    i, r = _ident(), _ident()
    i_state, hello_init = initiator_start(i)
    _, hello_resp = responder_receive_init(r, hello_init)
    hello_resp["signature"] = b"\x00" * 64
    with pytest.raises(AKEError, match="signature invalid"):
        initiator_finish(i_state, hello_resp)


def test_bad_initiator_signature_rejected():
    i, r = _ident(), _ident()
    i_state, hello_init = initiator_start(i)
    r_state, hello_resp = responder_receive_init(r, hello_init)
    initiator_finish(i_state, hello_resp)
    confirm = initiator_confirm(i_state, i)
    confirm["signature"] = b"\x00" * 64
    with pytest.raises(AKEError, match="signature invalid"):
        responder_finish(r_state, confirm)


def test_ciphertext_tampering_detected():
    i, r = _ident(), _ident()
    i_state, r_state = _full_handshake(i, r)
    ct = seal(i_state, b"hello")
    bad = bytes([ct[0] ^ 0xFF]) + ct[1:]
    with pytest.raises(AKEError, match="decrypt failed"):
        open_(r_state, bad)


def test_replay_in_session_rejected():
    i, r = _ident(), _ident()
    i_state, r_state = _full_handshake(i, r)
    ct = seal(i_state, b"hello")
    open_(r_state, ct)
    with pytest.raises(AKEError, match="decrypt failed"):
        open_(r_state, ct)


def test_replay_from_old_session_rejected():
    i, r = _ident(), _ident()
    i_state1, r_state1 = _full_handshake(i, r)
    ct_old = seal(i_state1, b"old")
    open_(r_state1, ct_old)

    _, r_state2 = _full_handshake(i, r)
    with pytest.raises(AKEError, match="decrypt failed"):
        open_(r_state2, ct_old)
