"""Local state: TOML config (with sane defaults) + TOFU trust store.

Config is read with the stdlib :mod:`tomllib` and written by a small hand-rolled
emitter (no writer dependency). On first run a component writes its default
config to disk, so a fresh checkout runs with zero setup — no manual key
copying, no hand-editing a config before it will start.

:class:`TrustStore` implements trust-on-first-use identity pinning, persisted
as JSON next to the config. First contact with an identity pins it; a later
contact from the same address with a *different* identity logs a warning (the
classic TOFU "key changed" signal) but stays permissive by default.
"""
from __future__ import annotations

import base64
import json
import os
import time
import tomllib
from pathlib import Path
from typing import Any, Optional


# --------------------------------------------------------------------------- #
# TOML config
# --------------------------------------------------------------------------- #
def _merge(base: dict, over: dict) -> dict:
    for key, val in over.items():
        if isinstance(val, dict) and isinstance(base.get(key), dict):
            _merge(base[key], val)
        else:
            base[key] = val
    return base


def _toml_value(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return repr(v)
    if isinstance(v, str):
        return json.dumps(v)
    if isinstance(v, (list, tuple)):
        return "[" + ", ".join(_toml_value(x) for x in v) + "]"
    return json.dumps(str(v))


def dump_toml(cfg: dict) -> str:
    out: list[str] = []

    def walk(d: dict, path: list[str]) -> None:
        scalars = [(k, v) for k, v in d.items() if not isinstance(v, dict)]
        tables = [(k, v) for k, v in d.items() if isinstance(v, dict)]
        for k, v in scalars:
            out.append(f"{k} = {_toml_value(v)}")
        for k, v in tables:
            if out:
                out.append("")
            out.append("[" + ".".join(path + [k]) + "]")
            walk(v, path + [k])

    walk(cfg, [])
    return "\n".join(out) + "\n"


def load_config(path: Path, defaults: dict) -> dict:
    """Deep-merge *defaults* with the TOML file at *path*.

    Creates the file (with defaults) if it is missing, so the first run is
    self-configuring.
    """
    # NB: no Path() wrap — a client vault's Path-like façade (Path-vaulted
    # runs) must survive; everything else is already a Path.
    path = Path(path) if isinstance(path, str) else path
    if path.exists():
        with path.open("rb") as fh:
            file_cfg = tomllib.load(fh)
        merged = _merge(json.loads(json.dumps(defaults)), file_cfg)
    else:
        merged = json.loads(json.dumps(defaults))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(dump_toml(merged))
    return merged


def save_config(path: Path, cfg: dict) -> None:
    path = Path(path) if isinstance(path, str) else path
    path.write_text(dump_toml(cfg))


# --------------------------------------------------------------------------- #
# Addresses
# --------------------------------------------------------------------------- #
def split_host_port(text: str) -> tuple[str, Optional[int]]:
    """Split a ``host:port`` address into its parts.

    Understands ``host:port``, the bracketed IPv6 literal form
    ``[::1]:547``, a bare ``host``, and a bare IPv6 literal (``::1``).
    The port comes back ``None`` when the text carries none; ``ValueError``
    on empty input or a non-numeric port.
    """
    text = (text or "").strip()
    if not text:
        raise ValueError("empty address")
    if text.startswith("["):                        # [::1] or [::1]:547
        host, _, tail = text[1:].partition("]")
        port_text = tail.lstrip(":")
    elif text.count(":") == 1:                      # host:port
        host, _, port_text = text.partition(":")
    else:                                           # bare host / IPv6 literal
        host, port_text = text, ""
    if not host:
        raise ValueError(f"missing host in {text!r}")
    if port_text and not port_text.isdigit():
        raise ValueError(f"bad port in {text!r}")
    return host, int(port_text) if port_text else None


# --------------------------------------------------------------------------- #
# TOFU trust store
# --------------------------------------------------------------------------- #
class TrustStore:
    """Pins peer identities on first use (JSON-backed)."""

    def __init__(self, path: Path, logger=None):
        # NB: no Path() wrap — keeps a client vault's Path-like façade
        # intact (reads decrypt, writes encrypt; the atomic tmp+replace
        # below then operates on the real files via __fspath__).
        self._path = Path(path) if isinstance(path, str) else path
        self._logger = logger
        self._pins: dict[str, dict] = {}
        self._by_addr: dict[str, str] = {}
        if self._path.exists():
            try:
                data = json.loads(self._path.read_text())
                self._pins = data.get("pins", {})
                self._by_addr = data.get("by_addr", {})
            except (json.JSONDecodeError, OSError):
                pass

    @staticmethod
    def _key(id_pub: bytes) -> str:
        return base64.b64encode(id_pub).decode()

    def verify(self, id_pub: bytes, role: str, addr: str) -> bool:
        """TOFU-check a peer identity. Returns True if trusted/pinned."""
        key = self._key(id_pub)
        now = time.time()
        rec = self._pins.get(key)
        prev_addr = self._by_addr.get(addr)
        if rec is None:
            self._pins[key] = {
                "role": role, "addr": addr,
                "first_seen": now, "last_seen": now,
            }
            if self._logger:
                self._logger.info(f"TOFU: pinned new {role} identity at {addr}")
        elif prev_addr is not None and prev_addr != key:
            # Same address, different identity — the classic MITM signal.
            if self._logger:
                self._logger.warning(
                    f"TOFU: identity at {addr} CHANGED "
                    f"({prev_addr[:10]}… -> {key[:10]}…) — possible MITM"
                )
        else:
            rec["role"] = role
            rec["last_seen"] = now
        # Record the addr→identity mapping on *every* contact (including the
        # first), otherwise the changed-identity warning fires one late.
        self._by_addr[addr] = key
        self._save()
        return True

    def known(self, id_pub: bytes) -> bool:
        return self._key(id_pub) in self._pins

    def _save(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        # Atomic: a crash mid-write must not leave a torn trust.json behind
        # (it is re-read on every start and silently ignored when corrupt).
        # The pid + nonce suffix matters whenever writers share one data
        # directory (three mesh nodes, or several handler threads in one
        # component): a fixed ".tmp" name lets the second writer's
        # os.replace() fail with ENOENT once the first consumed the file.
        tmp = self._path.with_suffix(
            self._path.suffix
            + f".tmp{os.getpid()}-{os.urandom(3).hex()}")
        tmp.write_text(
            json.dumps({"pins": self._pins, "by_addr": self._by_addr}, indent=2)
        )
        os.replace(tmp, self._path)

    def dump(self) -> dict:
        return {"pins": dict(self._pins), "by_addr": dict(self._by_addr)}
