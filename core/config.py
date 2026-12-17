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
import threading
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
    """Pins peer identities on first use (JSON-backed).

    Thread-safe by design: ``verify`` runs concurrently from node accept
    threads + the mesh thread (and the controller's link threads), so
    every mutation and the save itself take ``self._lock`` — a dict
    mutated mid-``json.dumps`` used to raise RuntimeError out of a narrow
    catch in the server's inbound path and leak the socket.

    Saves are debounced: a NEW pin saves immediately (pins are rare and
    load-bearing); other churn (last_seen refreshes, addr remaps) is
    batched by a daemon saver thread (:attr:`_SAVE_INTERVAL_S`) and by
    :meth:`flush`. Worst case on a hard exit: last_seen up to one
    interval stale — pins are never lost.
    """

    #: Debounce interval for non-pin churn (daemon saver thread).
    _SAVE_INTERVAL_S = 2.0
    #: Upper bound on by_addr entries: node-side trust.json would
    #: otherwise grow one entry per client reconnect (ephemeral ports).
    #: Oldest-by-pin-last_seen entries are dropped first.
    _BY_ADDR_MAX = 256

    def __init__(self, path: Path, logger=None):
        # NB: no Path() wrap — keeps a client vault's Path-like façade
        # intact (reads decrypt, writes encrypt; the atomic tmp+replace
        # below then operates on the real files via __fspath__).
        self._path = Path(path) if isinstance(path, str) else path
        self._logger = logger
        self._lock = threading.RLock()
        self._pins: dict[str, dict] = {}
        self._by_addr: dict[str, str] = {}
        self._dirty = False
        self._stop = threading.Event()
        if self._path.exists():
            try:
                data = json.loads(self._path.read_text())
                self._pins = data.get("pins", {})
                self._by_addr = data.get("by_addr", {})
            except (json.JSONDecodeError, OSError):
                pass
        self._saver = threading.Thread(
            target=self._save_loop, name="trust-saver", daemon=True)
        self._saver.start()

    # -- persistence --------------------------------------------------------- #
    def _save_loop(self) -> None:
        while not self._stop.wait(self._SAVE_INTERVAL_S):
            self.flush()

    def flush(self) -> None:
        """Persist pending churn now (no-op when clean)."""
        with self._lock:
            if self._dirty:
                self._save_locked()

    @staticmethod
    def _key(id_pub: bytes) -> str:
        return base64.b64encode(id_pub).decode()

    def verify(self, id_pub: bytes, role: str, addr: str) -> bool:
        """TOFU-check a peer identity. Returns True if trusted/pinned."""
        key = self._key(id_pub)
        now = time.time()
        with self._lock:
            rec = self._pins.get(key)
            prev_addr = self._by_addr.get(addr)
            if rec is None:
                self._pins[key] = {
                    "role": role, "addr": addr,
                    "first_seen": now, "last_seen": now,
                }
                if prev_addr is not None and prev_addr != key:
                    # Known address, new identity — key rotation (or
                    # MITM). The contract promises a warning here; the
                    # old code re-pinned silently because the fresh key
                    # had no pin record yet.
                    if self._logger:
                        self._logger.warning(
                            f"TOFU: identity at {addr} CHANGED "
                            f"({prev_addr[:10]}… -> {key[:10]}…) — "
                            f"possible key rotation or MITM"
                        )
                elif self._logger:
                    self._logger.info(
                        f"TOFU: pinned new {role} identity at {addr}")
                self._dirty = True
                self._save_locked()  # pins are rare + load-bearing
            else:
                if prev_addr is not None and prev_addr != key:
                    # Same address, different identity — the MITM signal.
                    if self._logger:
                        self._logger.warning(
                            f"TOFU: identity at {addr} CHANGED "
                            f"({prev_addr[:10]}… -> {key[:10]}…) — "
                            f"possible MITM"
                        )
                rec["role"] = role
                rec["last_seen"] = now  # the warn branch used to skip this
                self._dirty = True
            # Record the addr→identity mapping on *every* contact (including
            # the first), otherwise the changed-identity warning fires one
            # late.
            self._by_addr[addr] = key
            self._prune_by_addr_locked()
            return True

    def known(self, id_pub: bytes) -> bool:
        with self._lock:
            return self._key(id_pub) in self._pins

    def _prune_by_addr_locked(self) -> None:
        """Bound by_addr (see _BY_ADDR_MAX): node-side trust.json would
        grow one entry per client reconnect (ephemeral ports). Drop the
        entries whose pins went stale first, then the oldest."""
        excess = len(self._by_addr) - self._BY_ADDR_MAX
        if excess <= 0:
            return

        def _ts(addr: str) -> float:
            rec = self._pins.get(self._by_addr[addr]) or {}
            return float(rec.get("last_seen", 0.0))

        for addr in sorted(self._by_addr, key=_ts)[:excess]:
            del self._by_addr[addr]

    def _save_locked(self) -> None:
        """Write trust.json atomically (caller holds the lock)."""
        self._dirty = False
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
        with self._lock:
            return {"pins": dict(self._pins), "by_addr": dict(self._by_addr)}
