from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass

import cbor2
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ..identity import compute_node_id

PROTOCOL_VERSION = 1
SESSION_ID_LEN = 16
NONCE_LEN = 32
COUNTER_LEN = 8
AEAD_NONCE_LEN = 12


class AKEError(Exception):
    pass


def _canonical_transcript(
    session_id: bytes,
    i_node_id: bytes,
    i_identity_pk: bytes,
    i_eph_pk: bytes,
    i_nonce: bytes,
    r_node_id: bytes,
    r_identity_pk: bytes,
    r_eph_pk: bytes,
    r_nonce: bytes,
) -> bytes:
    return cbor2.dumps(
        {
            "version": PROTOCOL_VERSION,
            "session_id": session_id,
            "initiator": {
                "node_id": i_node_id,
                "identity_pk": i_identity_pk,
                "ephemeral_pk": i_eph_pk,
                "nonce": i_nonce,
            },
            "responder": {
                "node_id": r_node_id,
                "identity_pk": r_identity_pk,
                "ephemeral_pk": r_eph_pk,
                "nonce": r_nonce,
            },
        }
    )


def _derive_keys(shared: bytes, transcript: bytes) -> tuple[bytes, bytes]:
    salt = hashlib.sha256(transcript).digest()
    prk = HKDF(
        algorithm=hashes.SHA256(), length=32, salt=salt, info=b"overlay v1"
    ).derive(shared)
    k_i2r = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"overlay v1 I2R",
    ).derive(prk)
    k_r2i = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"overlay v1 R2I",
    ).derive(prk)
    return k_i2r, k_r2i


@dataclass
class AKEState:
    session_id: bytes
    role: str
    own_node_id: bytes
    own_identity_pk: bytes
    own_eph_sk: X25519PrivateKey
    own_eph_pk: bytes
    own_nonce: bytes
    peer_node_id: bytes = b""
    peer_identity_pk: bytes = b""
    peer_eph_pk: bytes = b""
    peer_nonce: bytes = b""
    transcript: bytes = b""
    send_key: bytes = b""
    recv_key: bytes = b""
    send_counter: int = 0
    recv_counter: int = 0
    established: bool = False


def initiator_start(identity) -> tuple[AKEState, dict]:
    session_id = secrets.token_bytes(SESSION_ID_LEN)
    eph_sk = X25519PrivateKey.generate()
    eph_pk = eph_sk.public_key().public_bytes_raw()
    nonce = secrets.token_bytes(NONCE_LEN)

    state = AKEState(
        session_id=session_id,
        role="initiator",
        own_node_id=identity.node_id,
        own_identity_pk=identity.public_key_bytes,
        own_eph_sk=eph_sk,
        own_eph_pk=eph_pk,
        own_nonce=nonce,
    )
    msg = {
        "version": PROTOCOL_VERSION,
        "session_id": session_id,
        "node_id": identity.node_id,
        "identity_pk": identity.public_key_bytes,
        "ephemeral_pk": eph_pk,
        "nonce": nonce,
    }
    return state, msg


def responder_receive_init(identity, msg: dict) -> tuple[AKEState, dict]:
    if msg.get("version") != PROTOCOL_VERSION:
        raise AKEError("bad version")

    try:
        i_node_id = bytes(msg["node_id"])
        i_identity_pk = bytes(msg["identity_pk"])
        i_eph_pk = bytes(msg["ephemeral_pk"])
        i_nonce = bytes(msg["nonce"])
        session_id = bytes(msg["session_id"])
    except (KeyError, TypeError) as exc:
        raise AKEError(f"malformed HELLO_INIT: {exc}") from exc

    if compute_node_id(i_identity_pk) != i_node_id:
        raise AKEError("initiator node_id does not match identity_pk")

    eph_sk = X25519PrivateKey.generate()
    eph_pk = eph_sk.public_key().public_bytes_raw()
    nonce = secrets.token_bytes(NONCE_LEN)

    transcript = _canonical_transcript(
        session_id,
        i_node_id,
        i_identity_pk,
        i_eph_pk,
        i_nonce,
        identity.node_id,
        identity.public_key_bytes,
        eph_pk,
        nonce,
    )
    signature_r = identity.sign(transcript)

    state = AKEState(
        session_id=session_id,
        role="responder",
        own_node_id=identity.node_id,
        own_identity_pk=identity.public_key_bytes,
        own_eph_sk=eph_sk,
        own_eph_pk=eph_pk,
        own_nonce=nonce,
        peer_node_id=i_node_id,
        peer_identity_pk=i_identity_pk,
        peer_eph_pk=i_eph_pk,
        peer_nonce=i_nonce,
        transcript=transcript,
    )

    peer_pub = X25519PublicKey.from_public_bytes(i_eph_pk)
    shared = eph_sk.exchange(peer_pub)
    k_i2r, k_r2i = _derive_keys(shared, transcript)

    state.send_key = k_r2i
    state.recv_key = k_i2r

    resp = {
        "version": PROTOCOL_VERSION,
        "session_id": session_id,
        "node_id": identity.node_id,
        "identity_pk": identity.public_key_bytes,
        "ephemeral_pk": eph_pk,
        "nonce": nonce,
        "signature": signature_r,
    }
    return state, resp


def initiator_finish(state: AKEState, msg: dict) -> None:
    if state.role != "initiator":
        raise AKEError("wrong role")

    try:
        if bytes(msg["session_id"]) != state.session_id:
            raise AKEError("session_id mismatch")
        r_node_id = bytes(msg["node_id"])
        r_identity_pk = bytes(msg["identity_pk"])
        r_eph_pk = bytes(msg["ephemeral_pk"])
        r_nonce = bytes(msg["nonce"])
        signature_r = bytes(msg["signature"])
    except (KeyError, TypeError) as exc:
        raise AKEError(f"malformed HELLO_RESP: {exc}") from exc

    if compute_node_id(r_identity_pk) != r_node_id:
        raise AKEError("responder node_id does not match identity_pk")

    transcript = _canonical_transcript(
        state.session_id,
        state.own_node_id,
        state.own_identity_pk,
        state.own_eph_pk,
        state.own_nonce,
        r_node_id,
        r_identity_pk,
        r_eph_pk,
        r_nonce,
    )

    try:
        Ed25519PublicKey.from_public_bytes(r_identity_pk).verify(
            signature_r, transcript
        )
    except InvalidSignature as exc:
        raise AKEError("responder signature invalid") from exc

    state.peer_node_id = r_node_id
    state.peer_identity_pk = r_identity_pk
    state.peer_eph_pk = r_eph_pk
    state.peer_nonce = r_nonce
    state.transcript = transcript

    peer_pub = X25519PublicKey.from_public_bytes(r_eph_pk)
    shared = state.own_eph_sk.exchange(peer_pub)
    k_i2r, k_r2i = _derive_keys(shared, transcript)

    state.send_key = k_i2r
    state.recv_key = k_r2i


def initiator_confirm(state: AKEState, identity) -> dict:
    if state.role != "initiator" or not state.transcript:
        raise AKEError("initiator not ready")
    signature_i = identity.sign(state.transcript)
    state.established = True
    return {
        "version": PROTOCOL_VERSION,
        "session_id": state.session_id,
        "signature": signature_i,
    }


def responder_finish(state: AKEState, msg: dict) -> None:
    if state.role != "responder":
        raise AKEError("wrong role")
    try:
        if bytes(msg["session_id"]) != state.session_id:
            raise AKEError("session_id mismatch")
        signature_i = bytes(msg["signature"])
    except (KeyError, TypeError) as exc:
        raise AKEError(f"malformed HELLO_CONFIRM: {exc}") from exc

    try:
        Ed25519PublicKey.from_public_bytes(state.peer_identity_pk).verify(
            signature_i, state.transcript
        )
    except InvalidSignature as exc:
        raise AKEError("initiator signature invalid") from exc
    state.established = True


def _aead_nonce(session_id: bytes, counter: int) -> bytes:
    return session_id[:4] + counter.to_bytes(COUNTER_LEN, "big")


def seal(state: AKEState, plaintext: bytes, aad: bytes = b"") -> bytes:
    if not state.established:
        raise AKEError("handshake not established")
    nonce = _aead_nonce(state.session_id, state.send_counter)
    ct = AESGCM(state.send_key).encrypt(nonce, plaintext, aad)
    state.send_counter += 1
    return ct


def open_(state: AKEState, ciphertext: bytes, aad: bytes = b"") -> bytes:
    if not state.established:
        raise AKEError("handshake not established")
    nonce = _aead_nonce(state.session_id, state.recv_counter)
    try:
        pt = AESGCM(state.recv_key).decrypt(nonce, ciphertext, aad)
    except Exception as exc:
        raise AKEError("decrypt failed (bad tag / replay / tamper)") from exc
    state.recv_counter += 1
    return pt


def destroy(state: AKEState) -> None:
    state.send_key = b"\x00" * len(state.send_key)
    state.recv_key = b"\x00" * len(state.recv_key)
    state.established = False
