"""Squall shared package — the one module all three components agree on.

Re-exports the core contract so components can simply ``from core import ...``:

* :mod:`core.crypto`   — Ed25519 identities, X25519 sessions, ChaCha20-Poly1305
  + HKDF, counter-based key rotation.
* :mod:`core.frame`    — framed/encrypted/replay-protected ``Connection``.
* :mod:`core.protocol` — message envelope, ``MsgType``, mutual-auth handshake.
* :mod:`core.metrics`  — ``MetricsSnapshot`` + latency histogram.
* :mod:`core.config`   — TOML config (auto-create) + TOFU ``TrustStore``.
* :mod:`core.log`      — shared logger.
"""
from .crypto import (
    PROTOCOL_VERSION,
    REKEY_EVERY,
    EphemeralKey,
    IdentityKey,
    SessionCipher,
)
from .frame import Connection, ReplayWindow, read_plain, write_plain
from .protocol import (
    HandshakeError,
    MsgType,
    b64d,
    b64e,
    body_of,
    envelope,
    handshake,
    mtype,
)
from .metrics import LatencyHistogram, LatencySummary, MetricsSnapshot
from .config import (
    TrustStore,
    dump_toml,
    load_config,
    save_config,
    split_host_port,
)
from .log import get_logger

__all__ = [
    "PROTOCOL_VERSION",
    "REKEY_EVERY",
    "EphemeralKey",
    "IdentityKey",
    "SessionCipher",
    "Connection",
    "ReplayWindow",
    "read_plain",
    "write_plain",
    "HandshakeError",
    "MsgType",
    "b64d",
    "b64e",
    "body_of",
    "envelope",
    "handshake",
    "mtype",
    "LatencyHistogram",
    "LatencySummary",
    "MetricsSnapshot",
    "TrustStore",
    "dump_toml",
    "load_config",
    "save_config",
    "split_host_port",
    "get_logger",
]
