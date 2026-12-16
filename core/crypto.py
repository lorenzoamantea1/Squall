"""Ed25519 identities, X25519 sessions, ChaCha20-Poly1305 AEAD.

Trust model (stronger than pyBotnet's RSA-2048 + AES-GCM):

* **Identities** are Ed25519 keypairs (fast, small, modern) — one per component
  (controller, node, client), auto-generated on first run, no manual key copying.
* **Sessions** use X25519 ECDH. Each side contributes an ephemeral X25519 key;
  the shared secret is run through HKDF-SHA256 with the two identity public
  keys as salt, producing a *master* secret known only to the pair.
* **Encryption** is ChaCha20-Poly1305 (AEAD). Every frame is authenticated and
  carries a monotonic sequence number bound into the AAD, giving replay
  protection and tamper evidence on top of confidentiality.
* **Key rotation** is counter-based and needs no round-trip: the master secret
  is re-expanded through HKDF every ``REKEY_EVERY`` frames (``epoch =
  seq // REKEY_EVERY``). A compromised epoch key does not reveal earlier or
  later epochs, so the session has forward secrecy across its whole lifetime.

Both peers derive identical material because the HKDF salt is the *sorted*
concatenation of the two identity public keys, and X25519 exchange is
symmetric.
"""
from __future__ import annotations

import base64
import os
from pathlib import Path
from typing import Optional

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PROTOCOL_VERSION = 1
#: Rotate the session key every this many frames (epoch boundary).
REKEY_EVERY = 1 << 16
#: HKDF info strings.
_MASTER_INFO = b"squall/v1/master"
_REKEY_INFO = b"squall/v1/rekey"


# --------------------------------------------------------------------------- #
# Identities (Ed25519)
# --------------------------------------------------------------------------- #
class IdentityKey:
    """A persistent Ed25519 identity used to sign and verify frames."""

    __slots__ = ("_private", "_public_bytes")

    def __init__(self, private: Optional[Ed25519PrivateKey] = None):
        self._private = private or Ed25519PrivateKey.generate()
        self._public_bytes = self._private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )

    @property
    def public_bytes(self) -> bytes:
        return self._public_bytes

    def public_b64(self) -> str:
        return base64.b64encode(self._public_bytes).decode()

    def sign(self, data: bytes) -> bytes:
        return self._private.sign(data)

    @staticmethod
    def verify(public_bytes: bytes, data: bytes, signature: bytes) -> bool:
        try:
            Ed25519PublicKey.from_public_bytes(public_bytes).verify(signature, data)
            return True
        except Exception:
            return False

    @staticmethod
    def from_public_bytes(raw: bytes) -> "IdentityKey":
        # A verify-only identity (no private half) — used for peers.
        obj = object.__new__(IdentityKey)
        obj._private = None  # type: ignore[assignment]
        obj._public_bytes = raw
        return obj

    def has_private(self) -> bool:
        return self._private is not None

    # -- persistence -------------------------------------------------------- #
    @staticmethod
    def load_or_generate(private_path: Path, public_path: Path) -> "IdentityKey":
        """Load a PEM identity from disk, generating + saving it if absent."""
        if private_path.exists() and public_path.exists():
            private = serialization.load_pem_private_key(
                private_path.read_bytes(), password=None
            )
            if not isinstance(private, Ed25519PrivateKey):
                raise TypeError(
                    f"{private_path} is not an Ed25519 PEM key "
                    f"(got {type(private).__name__})"
                )
            return IdentityKey(private)
        private = Ed25519PrivateKey.generate()
        ident = IdentityKey(private)
        private_path.parent.mkdir(parents=True, exist_ok=True)
        private_path.write_bytes(
            private.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        public_path.write_bytes(
            private.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
        try:
            os.chmod(private_path, 0o600)
        except OSError:
            pass
        return ident


# --------------------------------------------------------------------------- #
# Ephemeral session material (X25519 + HKDF + ChaCha20-Poly1305)
# --------------------------------------------------------------------------- #
class EphemeralKey:
    """An ephemeral X25519 keypair, fresh per connection."""

    __slots__ = ("_private",)

    def __init__(self):
        self._private = X25519PrivateKey.generate()

    @property
    def public_bytes(self) -> bytes:
        return self._private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )

    def exchange(self, remote_public_bytes: bytes) -> bytes:
        """X25519 shared secret with a remote public key (32 bytes)."""
        remote = X25519PublicKey.from_public_bytes(remote_public_bytes)
        return self._private.exchange(remote)


class SessionCipher:
    """Derives per-epoch ChaCha20-Poly1305 keys from a master secret.

    ``epoch`` is derived from the frame sequence number by the caller, so both
    ends rotate in lock-step with zero extra messages.
    """

    __slots__ = ("_master", "_cache")

    def __init__(self, master: bytes):
        self._master = master
        self._cache: dict[int, ChaCha20Poly1305] = {}

    @staticmethod
    def derive_master(
        local_x: EphemeralKey,
        remote_x_public: bytes,
        local_id_public: bytes,
        remote_id_public: bytes,
    ) -> bytes:
        shared = local_x.exchange(remote_x_public)
        # Sorted salt => both peers compute the identical salt.
        salt = b"".join(sorted((local_id_public, remote_id_public)))
        return HKDF(
            algorithm=hashes.SHA256(), length=32, salt=salt, info=_MASTER_INFO
        ).derive(shared)

    def cipher(self, epoch: int) -> ChaCha20Poly1305:
        c = self._cache.get(epoch)
        if c is None:
            okm = HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=None,
                info=_REKEY_INFO + b"/" + str(epoch).encode(),
            ).derive(self._master)
            c = ChaCha20Poly1305(okm)
            if len(self._cache) > 8:  # bound the cache; old epochs are rare
                self._cache.clear()
            self._cache[epoch] = c
        return c

    @staticmethod
    def epoch_for(seq: int) -> int:
        return seq // REKEY_EVERY
