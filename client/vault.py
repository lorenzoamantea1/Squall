"""Transparent encryption for the client's footprint (client-side only).

A packaged client should leave as few readable traces as possible: the
persistent data (identity keys, ``trust.json``, ``client.toml``) and the
background log are encrypted **per file** with ChaCha20-Poly1305
(``cryptography`` — already a dependency) under an auto-generated random
32-byte key kept in a hidden 0600 keyfile (``vault.key``) inside the data
area. The keyfile itself stays plaintext — its protection is location +
permissions, not content — which keeps everything zero-config and
headless-safe.

Scheme: every encrypted file is ``nonce(12) || ciphertext || tag(16)``;
the log uses **per-record** encryption (one independently encrypted line
per record — base64 of nonce+ct+tag — so append-only works without
rewriting). :class:`VaultedPath` makes this invisible to the loaders:
``core.load_config`` / ``TrustStore`` / ``IdentityKey`` receive a
Path-like façade and cannot tell encryption happened. Tamper detection
comes free from the AEAD tag: :exc:`VaultError` (an ``OSError`` subclass,
so existing corrupt-tolerant callers keep working) and marker lines for
corrupt log records.

The source tree keeps ``client/data`` in plaintext — dev transparency.
Encryption + the hidden location apply to packaged runs only (see
:func:`client.daemon.resolve_data_dir`).
"""
from __future__ import annotations

import base64
import os
import pathlib
from typing import Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

KEY_BYTES = 32
NONCE_BYTES = 12
TAG_BYTES = 16


class VaultError(OSError):
    """A record failed its AEAD check (tampered, truncated, wrong key).

    Subclasses :exc:`OSError` so the existing corrupt-tolerant callers
    (``TrustStore`` silently ignores an unreadable file) keep working
    unchanged.
    """


def load_or_create_key(key_path) -> bytes:
    """The data area's 32-byte key — created 0600 on first use, reused
    after. Its protection is location + permissions, not content."""
    key_path = pathlib.Path(key_path)
    try:
        blob = key_path.read_bytes()
        if len(blob) == KEY_BYTES:
            try:
                os.chmod(key_path, 0o600)
            except OSError:
                pass
            return blob
    except FileNotFoundError:
        pass
    # Missing, or damaged to the wrong size: regenerate (the records that
    # existed were keyed by the lost key anyway).
    key = os.urandom(KEY_BYTES)
    key_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = key_path.with_name(
        key_path.name + f".tmp{os.getpid()}-{os.urandom(3).hex()}")
    tmp.write_bytes(key)
    os.chmod(tmp, 0o600)
    os.replace(tmp, key_path)
    return key


class Vault:
    """ChaCha20-Poly1305 encrypt/decrypt for one data area."""

    __slots__ = ("_key", "_aead")

    def __init__(self, key: bytes):
        if len(key) != KEY_BYTES:
            raise ValueError(f"vault key must be {KEY_BYTES} bytes, "
                             f"got {len(key)}")
        self._key = bytes(key)
        self._aead = ChaCha20Poly1305(self._key)

    @property
    def key(self) -> bytes:
        return self._key

    # -- primitives ----------------------------------------------------------- #
    def encrypt(self, data: bytes) -> bytes:
        """``nonce || ciphertext || tag`` — a fresh nonce per call."""
        nonce = os.urandom(NONCE_BYTES)
        return nonce + self._aead.encrypt(nonce, data, None)

    def decrypt(self, blob: bytes) -> bytes:
        if len(blob) < NONCE_BYTES + TAG_BYTES:
            raise VaultError("record shorter than nonce+tag")
        try:
            return self._aead.decrypt(blob[:NONCE_BYTES], blob[NONCE_BYTES:],
                                      None)
        except InvalidTag:
            raise VaultError("bad AEAD tag — tampered or wrong key") from None

    def wrap(self, path) -> "VaultedPath":
        """A Path-like façade that reads/writes *path* encrypted."""
        return VaultedPath(path, self)

    # -- file helpers (used by VaultedPath + the one-shot migration) ----------- #
    def read_bytes(self, path) -> bytes:
        return self.decrypt(pathlib.Path(path).read_bytes())

    def write_bytes(self, path, data: bytes, *,
                    mode: Optional[int] = None) -> None:
        """Atomic (tmp + ``os.replace``); *mode* chmods the result."""
        path = pathlib.Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(
            path.name + f".tmp{os.getpid()}-{os.urandom(3).hex()}")
        try:
            tmp.write_bytes(self.encrypt(data))
            if mode is not None:
                os.chmod(tmp, mode)
            os.replace(tmp, path)
        except BaseException:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    def read_text(self, path, encoding: str = "utf-8") -> str:
        return self.read_bytes(path).decode(encoding)

    def write_text(self, path, data: str, *, encoding: str = "utf-8",
                   mode: Optional[int] = None) -> None:
        self.write_bytes(path, data.encode(encoding), mode=mode)


# -- per-record log lines ------------------------------------------------------- #

def encrypt_record(vault: Vault, line: bytes) -> bytes:
    """One log record: ``base64(nonce||ct||tag)`` — line-oriented."""
    return base64.b64encode(vault.encrypt(line))


def decode_record(vault: Vault, rec: bytes) -> bytes:
    return vault.decrypt(base64.b64decode(rec))


def read_records(path, vault: Vault) -> list[str]:
    """Decrypt a per-record log file. A corrupt record becomes a marker
    line instead of killing the reader — the AEAD tag makes tamper or
    rotation damage visible, not fatal."""
    path = pathlib.Path(path)
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return []
    out: list[str] = []
    for line in raw.split(b"\n"):
        if not line.strip():
            continue
        try:
            out.append(decode_record(vault, line).decode("utf-8"))
        except (VaultError, ValueError, UnicodeDecodeError):
            out.append("<corrupt record>")
    return out


# -- the Path-like façade --------------------------------------------------------- #

class _VaultWriter:
    """Buffering writer for ``open('w'/'wb')`` — encrypts on close."""

    __slots__ = ("_vpath", "_buf", "_closed")

    def __init__(self, vpath: "VaultedPath"):
        self._vpath = vpath
        self._buf = bytearray()
        self._closed = False

    def write(self, data) -> int:
        self._buf += data
        return len(data)

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._vpath.write_bytes(bytes(self._buf))

    def __enter__(self) -> "_VaultWriter":
        return self

    def __exit__(self, *exc) -> bool:
        self.close()
        return False


class VaultedPath:
    """A ``pathlib.Path``-like façade over encrypted storage.

    The loaders (``core.load_config`` / ``TrustStore`` / ``IdentityKey``)
    cannot tell it apart from a real path: reads decrypt, writes encrypt
    (atomic tmp + ``os.replace``), and ``os.*`` calls reach the real file
    via ``__fspath__`` — so ``os.chmod(identity, 0o600)`` keeps its
    meaning. ``open`` decrypts ``rb``/``r`` into memory and encrypts
    ``wb``/``w`` on close; other modes pass through to the real file.
    """

    __slots__ = ("_path", "_vault")

    def __init__(self, path, vault: Vault):
        self._path = pathlib.Path(path)
        self._vault = vault

    # -- pathlib protocol ------------------------------------------------------- #
    def __fspath__(self) -> str:
        return str(self._path)

    def __str__(self) -> str:
        return str(self._path)

    def __repr__(self) -> str:
        return f"VaultedPath({str(self._path)!r})"

    def __eq__(self, other) -> bool:
        if isinstance(other, VaultedPath):
            return (self._path == other._path
                    and self._vault is other._vault)
        return NotImplemented

    def __hash__(self) -> int:
        return hash((self._path, id(self._vault)))

    @property
    def parent(self) -> "VaultedPath":
        return VaultedPath(self._path.parent, self._vault)

    @property
    def name(self) -> str:
        return self._path.name

    @property
    def suffix(self) -> str:
        return self._path.suffix

    def with_suffix(self, suffix: str) -> "VaultedPath":
        return VaultedPath(self._path.with_suffix(suffix), self._vault)

    def with_name(self, name: str) -> "VaultedPath":
        return VaultedPath(self._path.with_name(name), self._vault)

    def exists(self) -> bool:
        return self._path.exists()

    def is_file(self) -> bool:
        return self._path.is_file()

    def is_dir(self) -> bool:
        return self._path.is_dir()

    def mkdir(self, parents: bool = False, exist_ok: bool = False) -> None:
        self._path.mkdir(parents=parents, exist_ok=exist_ok)

    def chmod(self, mode: int) -> None:
        self._path.chmod(mode)

    def stat(self):
        return self._path.stat()

    def unlink(self, missing_ok: bool = False) -> None:
        try:
            self._path.unlink()
        except FileNotFoundError:
            if not missing_ok:
                raise

    # -- content: the vault does the work ---------------------------------------- #
    def read_bytes(self) -> bytes:
        return self._vault.decrypt(self._path.read_bytes())

    def write_bytes(self, data: bytes) -> None:
        self._vault.write_bytes(self._path, data)

    def read_text(self, encoding: Optional[str] = None,
                  errors: Optional[str] = None) -> str:
        return self.read_bytes().decode(encoding or "utf-8",
                                        errors or "strict")

    def write_text(self, data, encoding: Optional[str] = None,
                   errors: Optional[str] = None) -> None:
        blob = data.encode(encoding or "utf-8") if isinstance(data, str) \
            else bytes(data)
        self._vault.write_bytes(self._path, blob)

    def open(self, mode: str = "r", *args, **kwargs):
        if mode in ("rb", "r", "r+b"):
            import io
            data = self.read_bytes() if self._path.exists() else b""
            return io.BytesIO(data)
        if mode in ("wb", "w"):
            return _VaultWriter(self)
        return self._path.open(mode, *args, **kwargs)