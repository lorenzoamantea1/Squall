"""Message envelope + mutual-auth handshake.

Every steady-state frame is an envelope::

    {"type": "<MsgType>", "id": <str|null>, "ts": <epoch float>, "body": {...}}

``id`` correlates a request with its response (a ``COMMAND`` echoes its id on
the ``RESPONSE`` that completes it), replacing pyBotnet's drain-stale-responses
hack with explicit correlation.

The handshake gives **mutual** authentication: both peers exchange an Ed25519
identity + an ephemeral X25519 key in a plaintext ``hello``, derive a shared
session, then each signs an order-independent transcript of the two hellos.
A peer is trusted TOFU-style (pinned on first contact) unless a pre-shared key
bootstraps it.
"""
from __future__ import annotations

import base64
import json
import socket
import time
from enum import Enum
from typing import Optional

from .crypto import PROTOCOL_VERSION, IdentityKey, EphemeralKey, SessionCipher
from .frame import Connection, read_plain, write_plain


class MsgType(str, Enum):
    # connection control
    AUTH = "auth"
    AUTH_ACK = "auth_ack"
    PING = "ping"
    PONG = "pong"
    ERROR = "error"
    GOODBYE = "goodbye"
    REDIRECT = "redirect"        # node -> client: reconnect to a different node
    # fleet operations
    ROSTER = "roster"            # node -> controller: clients this node serves
    COMMAND = "command"          # controller -> node (-> client): attack/exec/payload/stop
    RESPONSE = "response"        # client -> node -> controller: correlated result
    METRICS = "metrics"          # client/node -> controller: metrics snapshot
    MESH = "mesh"                # node <-> node: peer gossip


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode()


def b64d(text: str) -> bytes:
    return base64.b64decode(text)


def envelope(msg_type: MsgType | str, body: Optional[dict] = None,
             msg_id: Optional[str] = None) -> dict:
    value = msg_type.value if isinstance(msg_type, MsgType) else msg_type
    return {"type": value, "id": msg_id, "ts": time.time(), "body": body or {}}


def mtype(env: dict) -> MsgType:
    return MsgType(env["type"])


def body_of(env: dict) -> dict:
    return env.get("body", {}) or {}


class HandshakeError(Exception):
    pass


def _transcript(hello_local: dict, hello_remote: dict) -> bytes:
    # Order-independent so both peers sign the identical challenge.
    parts = sorted(
        json.dumps(h, sort_keys=True, separators=(",", ":")).encode()
        for h in (hello_local, hello_remote)
    )
    return parts[0] + b"|" + parts[1]


def handshake(
    sock: socket.socket,
    identity: IdentityKey,
    ephemeral: EphemeralKey,
    role: str,
    *,
    initiator: bool,
    trust=None,
    peername: str = "",
    name: str = "",
    timeout: Optional[float] = None,
) -> tuple[Connection, bytes, str]:
    """Run the hello + mutual-auth handshake over *sock*.

    *name* rides along in the hello so peers can label the connection with
    the configured identity name (contract §2) instead of a pubkey hash.
    *timeout* bounds the plaintext hello/auth exchange; the socket is left
    blocking afterwards for the session.

    Returns ``(connection, peer_identity_bytes, peer_role)``. Raises
    :class:`HandshakeError` on a bad version, bad signature, or (optionally) a
    trust violation.
    """
    buf = bytearray()
    hello_local = {
        "proto": PROTOCOL_VERSION,
        "role": role,
        "name": name or role,
        "id_pub": identity.public_b64(),
        "x_pub": b64e(ephemeral.public_bytes),
        "ts": time.time(),
    }
    prev_timeout = sock.gettimeout()
    if timeout is not None:
        sock.settimeout(timeout)
    try:
        if initiator:
            write_plain(sock, hello_local)
            hello_remote = read_plain(sock, buf)
        else:
            hello_remote = read_plain(sock, buf)
            write_plain(sock, hello_local)
    except (json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
        raise HandshakeError(f"bad hello from peer: {exc}") from exc
    finally:
        # The session is blocking; an explicit handshake timeout must not
        # leak into it (a silent peer is reaped by keepalive, not recv).
        sock.settimeout(prev_timeout if timeout is None else None)

    if not hello_remote:
        raise HandshakeError("peer closed during hello")
    if hello_remote.get("proto") != PROTOCOL_VERSION:
        raise HandshakeError(
            f"protocol mismatch: local {PROTOCOL_VERSION}, "
            f"remote {hello_remote.get('proto')}"
        )
    try:
        remote_id = b64d(hello_remote["id_pub"])
        remote_x = b64d(hello_remote["x_pub"])
    except (KeyError, TypeError, ValueError) as exc:
        raise HandshakeError(f"malformed hello: {exc}") from exc

    master = SessionCipher.derive_master(
        ephemeral,
        remote_x,
        identity.public_bytes,
        remote_id,
    )
    conn = Connection(sock, SessionCipher(master))

    transcript = _transcript(hello_local, hello_remote)
    my_sig = b64e(identity.sign(transcript))

    if initiator:
        conn.send(envelope(MsgType.AUTH, {"role": role, "id_pub": identity.public_b64(),
                                          "sig": my_sig}))
        ack = conn.recv()
        if not ack or mtype(ack) != MsgType.AUTH_ACK:
            raise HandshakeError("expected auth_ack from peer")
        if not IdentityKey.verify(remote_id, transcript, b64d(ack["body"]["sig"])):
            raise HandshakeError("peer auth_ack signature invalid")
    else:
        auth = conn.recv()
        if not auth or mtype(auth) != MsgType.AUTH:
            raise HandshakeError("expected auth frame")
        sender_id = b64d(auth["body"]["id_pub"])
        if sender_id != remote_id:
            # The auth frame must be signed by the identity that sent hello.
            raise HandshakeError("auth identity differs from hello identity")
        if not IdentityKey.verify(sender_id, transcript, b64d(auth["body"]["sig"])):
            raise HandshakeError("peer auth signature invalid")
        remote_id = sender_id
        conn.send(envelope(MsgType.AUTH_ACK, {"ok": True, "sig": b64e(identity.sign(transcript))}))

    peer_role = hello_remote.get("role", "?")
    conn.peer_name = str(hello_remote.get("name") or "")
    if trust is not None:
        trust.verify(remote_id, peer_role, peername or _peername(sock))
    return conn, remote_id, peer_role


def _peername(sock: socket.socket) -> str:
    try:
        host, port = sock.getpeername()
        return f"{host}:{port}"
    except OSError:
        return ""
