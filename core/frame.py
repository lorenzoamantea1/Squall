"""Framed, encrypted, replay-protected transport.

Core layout of one frame::

    [ 4-byte BE body length ][ 8-byte BE seq ][ 12-byte nonce ][ ciphertext+tag ]

The ``seq`` bytes are bound into the AEAD Additional Authenticated Data, so a
flipped sequence number fails decryption. ``epoch = seq // REKEY_EVERY`` selects
the ChaCha20-Poly1305 key (see :mod:`core.crypto`), which is how key rotation
happens with no extra messages.

:class:`ReplayWindow` is the classic sliding-window bitmap: it accepts a seq if
it is new (above the window, or inside an unaccepted slot) and rejects it if the
slot was already used or it has fallen out of the window.
"""
from __future__ import annotations

import json
import os
import socket
import threading
from typing import Any, Optional

from .crypto import SessionCipher

_LEN = 4
_SEQ = 8
_NONCE = 12
_OVERHEAD = _LEN + _SEQ + _NONCE
#: Hard cap on one frame's body length. A corrupt or hostile length field
#: must not let a peer make us buffer gigabytes; past this we treat the
#: connection as dead (``recv`` returns None with ``last_error`` set).
MAX_FRAME = 8 << 20


class ReplayWindow:
    """Sliding-window replay detector (default 2048 slots)."""

    __slots__ = ("_size", "_max", "_bits")

    def __init__(self, size: int = 2048):
        self._size = size
        self._max = -1
        self._bits = 0

    def check(self, seq: int) -> bool:
        """Return True if *seq* is acceptable (new), False if replay/old."""
        if self._max < 0:
            self._max = seq
            self._bits = 1
            return True
        if seq > self._max:
            shift = seq - self._max
            if shift >= self._size:
                self._bits = 0
            else:
                self._bits = (self._bits << shift) & ((1 << self._size) - 1)
            self._max = seq
            self._bits |= 1
            return True
        delta = self._max - seq
        if delta >= self._size:
            return False
        if (self._bits >> delta) & 1:
            return False
        self._bits |= 1 << delta
        return True


def _read_exact(sock: socket.socket, buf: bytearray, n: int) -> Optional[bytes]:
    while len(buf) < n:
        chunk = sock.recv(65536)
        if not chunk:
            return None
        buf.extend(chunk)
    out = bytes(buf[:n])
    del buf[:n]
    return out


class Connection:
    """One encrypted, replay-protected, self-rekeying connection.

    Constructed *after* the handshake (see :mod:`core.protocol`); both peers
    hold the same :class:`SessionCipher`. ``send``/``recv`` are safe to call
    from the reader thread and a single writer; the send sequence counter is
    lock-protected.
    """

    def __init__(self, sock: socket.socket, cipher: SessionCipher):
        self._sock = sock
        self._cipher = cipher
        self._send_seq = 0
        self._replay = ReplayWindow()
        self._buf = bytearray()
        self._send_lock = threading.Lock()
        self._closed = False
        #: The peer's configured identity name (from its hello), if any.
        self.peer_name: str = ""
        #: Why the last ``recv`` gave up (tamper / oversize / bad JSON), or
        #: None. ``None`` from ``recv`` means EOF *or* this error.
        self.last_error: Optional[str] = None

    # -- properties --------------------------------------------------------- #
    @property
    def sock(self) -> socket.socket:
        return self._sock

    @property
    def peername(self) -> str:
        try:
            host, port = self._sock.getpeername()
            return f"{host}:{port}"
        except OSError:
            return "?"

    @property
    def send_seq(self) -> int:
        return self._send_seq

    # -- I/O ---------------------------------------------------------------- #
    def send(self, obj: Any) -> None:
        """Serialize *obj* to JSON, encrypt, frame, and send.

        The whole encode+encrypt+sendall runs under one lock so concurrent
        senders on the same connection can never interleave a frame.
        """
        payload = json.dumps(obj, separators=(",", ":")).encode()
        with self._send_lock:
            self._send_seq += 1
            seq = self._send_seq
            seq_b = seq.to_bytes(_SEQ, "big")
            epoch = SessionCipher.epoch_for(seq)
            nonce = os.urandom(_NONCE)
            ct = self._cipher.cipher(epoch).encrypt(nonce, payload, seq_b)
            body = seq_b + nonce + ct
            self._sock.sendall(len(body).to_bytes(_LEN, "big") + body)

    def recv(self) -> Optional[dict]:
        """Read the next non-replay frame and return its decoded object.

        Returns ``None`` on clean EOF (peer closed).
        """
        while True:
            hdr = _read_exact(self._sock, self._buf, _LEN)
            if hdr is None:
                return None
            length = int.from_bytes(hdr, "big")
            if length == 0:
                continue
            if length > MAX_FRAME:
                self.last_error = f"frame too large ({length} > {MAX_FRAME})"
                return None
            body = _read_exact(self._sock, self._buf, length)
            if body is None:
                return None
            seq = int.from_bytes(body[:_SEQ], "big")
            nonce = body[_SEQ : _SEQ + _NONCE]
            ct = body[_SEQ + _NONCE :]
            if not self._replay.check(seq):
                continue  # replayed frame — discard, keep reading
            epoch = SessionCipher.epoch_for(seq)
            try:
                plaintext = self._cipher.cipher(epoch).decrypt(
                    nonce, ct, seq.to_bytes(_SEQ, "big")
                )
            except Exception:
                # Tampered or wrong-key frame: treat as fatal for this conn.
                self.last_error = "tampered or wrong-key frame"
                return None
            try:
                return json.loads(plaintext)
            except json.JSONDecodeError:
                self.last_error = "frame body is not valid JSON"
                return None

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self._sock.close()
        except OSError:
            pass


# --------------------------------------------------------------------------- #
# Plaintext handshake framing (used before the session key exists)
# --------------------------------------------------------------------------- #
def write_plain(sock: socket.socket, obj: Any) -> None:
    payload = json.dumps(obj, separators=(",", ":")).encode()
    sock.sendall(len(payload).to_bytes(_LEN, "big") + payload)


def read_plain(sock: socket.socket, buf: bytearray) -> Optional[dict]:
    hdr = _read_exact(sock, buf, _LEN)
    if hdr is None:
        return None
    length = int.from_bytes(hdr, "big")
    body = _read_exact(sock, buf, length)
    if body is None:
        return None
    return json.loads(body)
