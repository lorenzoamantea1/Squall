#!/usr/bin/env python3
"""Client entry point — join a node and run the flood engine.

    python client/main.py                    # join 127.0.0.1:547
    python client/main.py --node 10.0.0.5:547 --name client-7 --debug
    python client/main.py --background       # hidden, starts with the machine
    python client/main.py --autostart install

Bootstraps ``sys.path`` to the ``squall/`` root, loads
``client.toml`` (auto-created), the Ed25519 identity, the TOFU trust
store and attack plugins from the **resolved data dir** (see
:func:`client.daemon.resolve_data_dir`: ``client/data`` in a source
tree; the user data dir — or a hidden dir beside the executable when
read-only — for packaged runs), builds the engine + worker and runs
until SIGINT/SIGTERM.

``--background`` (alias ``--daemon``) detaches from the terminal — see
:mod:`client.daemon`; ``--autostart`` installs/removes/reports the
start-at-login entry (Windows Run key / Linux systemd-user or XDG).
Packaged runs additionally encrypt the persistent data + log per file
(ChaCha20-Poly1305 under a hidden 0600 keyfile — :mod:`client.vault`);
source trees keep ``client/data`` plaintext.
"""
from __future__ import annotations

import argparse
import asyncio
import os
import pathlib
import signal
import sys
from typing import Optional

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from core import (  # noqa: E402
    IdentityKey,
    TrustStore,
    get_logger,
    load_config,
    split_host_port,
)

from client import daemon  # noqa: E402
from client.engine.scheduler import Engine  # noqa: E402
from client.engine.methods import list_methods  # noqa: E402
from client.plugins import load_plugins  # noqa: E402
from client.vault import (  # noqa: E402
    Vault,
    VaultError,
    encrypt_record,
    load_or_create_key,
)
from client.worker import ClientWorker  # noqa: E402

def _component_dir() -> pathlib.Path:
    """``client/`` in a source tree, or next to a packaged executable.

    PyInstaller onefile runs from ``sys.executable`` (its own binary) and
    the zipapp bootstrap runs from a hidden temp dir; packaged builds keep
    their data elsewhere (see :func:`client.daemon.resolve_data_dir`) —
    ``COMPONENT_DIR`` now only feeds the one-shot migration of a
    pre-change build's plaintext ``<exe dir>/data``.
    """
    here = pathlib.Path(__file__).resolve().parent
    if getattr(sys, "frozen", False):          # PyInstaller
        return pathlib.Path(sys.executable).resolve().parent
    if "__compiled__" in globals():            # Nuitka onefile/standalone
        return pathlib.Path(sys.argv[0]).resolve().parent
    if any(part.endswith(".pyz") for part in here.parts):  # zipapp
        return pathlib.Path(sys.argv[0]).resolve().parent
    return here


COMPONENT_DIR = _component_dir()
#: The resolved data dir: the user data dir / hidden fallback for
#: packaged runs, ``client/data`` for source trees. Everything (keys/,
#: trust.json, client.toml, client.log, client.pid, vault.key) hangs off
#: it — and packaged runs keep it encrypted (:mod:`client.vault`).
DATA_DIR = daemon.resolve_data_dir()
KEYS_DIR = DATA_DIR / "keys"
CONFIG_PATH = DATA_DIR / "client.toml"

DEFAULTS = {
    "identity": {"name": "client-1"},
    "client": {"name": ""},
    "node": {"host": "127.0.0.1", "port": 547},
    "engine": {
        "default_concurrency": 100,
        "max_concurrency": 2000,
        "queue_size": 10000,
        "on_full": "shed",
        "metrics_interval_s": 2,
    },
    "reconnect": {"base_s": 1, "max_s": 30},
}

BANNER = r"""
   ____  _             _ _
  / ___|| | __ _  __ _| | |_
  \___ \| |/ _` |/ _` | | __|
   ___) | | (_| | (_| | | |_
  |____/|_|\__,_|\__,_|_|\__|   storm-fleet worker
"""


def _parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        prog="client", description="Squall client — flood engine worker"
    )
    ap.add_argument(
        "--node", metavar="HOST:PORT", default="",
        help="node to join (default: [node] from client.toml)",
    )
    ap.add_argument(
        "--name", default="",
        help="override [identity] name",
    )
    ap.add_argument(
        "--client-id", default="",
        help="override the stable client_id (default: [client] name, "
        "else first 12 hex of the identity pubkey)",
    )
    ap.add_argument("--debug", action="store_true", help="debug logging")
    ap.add_argument(
        "--background", "--daemon", dest="background", action="store_true",
        help="run hidden in the background (double-fork on POSIX, hidden "
             "re-exec on Windows); keeps running after the terminal goes "
             "away — output lands in the data dir's encrypted client.log",
    )
    ap.add_argument(
        "--autostart", metavar="install|uninstall|status",
        choices=("install", "uninstall", "status"),
        help="start the client at login/boot: Windows Run key, or a Linux "
             "systemd-user unit / XDG autostart entry; status reports the "
             "mechanism + state",
    )
    return ap.parse_args(argv)


def main(argv: Optional[list[str]] = None) -> None:
    args = _parse_args(argv)
    if args.autostart:
        print(daemon.autostart(args.autostart))
        return
    if args.background and not daemon.is_background_child():
        # Forward the original CLI overrides: the Windows branch re-execs
        # this script in the child, which re-parses sys.argv — without
        # this, --node/--name/--client-id/--debug would be lost. POSIX
        # ignores extra_args (the closure runs the original args), and the
        # child recognises itself via SQUALL_DAEMON, so a forwarded
        # --background never forks twice.
        extra = list(argv) if argv is not None else list(sys.argv[1:])
        try:
            daemon.spawn_background(DATA_DIR, lambda: _main_body(args),
                                    extra_args=extra)
        except RuntimeError as exc:
            print(f"error: {exc}", file=sys.stderr)
            raise SystemExit(1)
        return
    _main_body(args)


def _main_body(args: argparse.Namespace) -> None:
    """The actual client run — foreground, or inside the background child
    (which pins its PID for the duration)."""
    background_child = daemon.is_background_child()
    pid_path = DATA_DIR / "client.pid"
    if background_child:
        daemon.start_log_writer(DATA_DIR / "client.log")
        daemon.write_pid(pid_path)
    try:
        _run_client(args)
    finally:
        if background_child:
            # Push any buffered output (e.g. the banner) into the pipe
            # before the writer is drained and the fds closed.
            for stream in (sys.stdout, sys.stderr):
                try:
                    stream.flush()
                except (OSError, ValueError):
                    pass
            daemon.finish_log_writer()
            daemon.remove_pid(pid_path)


# -- vault + one-shot migration (packaged runs only) ----------------------------- #

def _open_vault(logger) -> Optional[Vault]:
    """The data area's vault for packaged runs (``None`` for source
    trees — ``client/data`` stays plaintext). Creates ``vault.key``
    (hidden 0600) on the first packaged run, then migrates a pre-change
    build's plaintext data over it (one-shot, best-effort)."""
    if daemon.packaged_executable() is None:
        return None
    vault = Vault(load_or_create_key(DATA_DIR / "vault.key"))
    _migrate_legacy(vault, logger)
    return vault


def _migrate_legacy(vault: Vault, logger,
                    old: Optional[pathlib.Path] = None,
                    new: Optional[pathlib.Path] = None) -> None:
    """One-shot: copy a pre-change build's plaintext ``<exe dir>/data``
    (identity keys, trust, config, log) into the resolved data dir,
    encrypted. Skips gracefully on any error; the old dir is left alone.
    The log is re-encrypted **per record** so it stays readable by
    :func:`client.vault.read_records`."""
    old = old if old is not None else (COMPONENT_DIR / "data")
    new = new if new is not None else DATA_DIR
    if not old.is_dir() or old == new:
        return
    if any((new / n).exists()
           for n in ("keys", "client.toml", "trust.json", "client.log")):
        return  # the new location already has data — nothing to migrate over
    try:
        for rel in ("client.toml", "trust.json"):
            src = old / rel
            if src.is_file():
                (new / rel).write_bytes(vault.encrypt(src.read_bytes()))
        keys_src = old / "keys"
        if keys_src.is_dir():
            for kf in sorted(keys_src.iterdir()):
                if not kf.is_file():
                    continue
                dst = new / "keys" / kf.name
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(vault.encrypt(kf.read_bytes()))
                if kf.name.endswith(".key"):
                    try:
                        os.chmod(dst, 0o600)
                    except OSError:
                        pass
        log_src = old / "client.log"
        if log_src.is_file():
            recs = [encrypt_record(vault, line.encode("utf-8") + b"\n")
                    for line in log_src.read_text(
                        encoding="utf-8",
                        errors="replace").splitlines()]
            if recs:
                (new / "client.log").write_bytes(b"\n".join(recs) + b"\n")
        logger.info(f"migrated legacy data {old} → {new}")
    except OSError as exc:
        logger.warning(f"legacy data migration skipped: {exc}")


def _run_client(args: argparse.Namespace) -> None:
    logger = get_logger("client", debug=args.debug)
    vault = _open_vault(logger)

    def _wrap(p: pathlib.Path) -> pathlib.Path:
        """Vault-wrapped in packaged runs; the plain path in source trees.
        The loaders cannot tell the difference (see :mod:`client.vault`)."""
        return vault.wrap(p) if vault is not None else p

    try:
        cfg = load_config(_wrap(CONFIG_PATH), DEFAULTS)
    except VaultError:
        logger.warning(f"{CONFIG_PATH.name} unreadable (tampered or wrong "
                       f"key) — regenerating defaults")
        try:
            _wrap(CONFIG_PATH).unlink(missing_ok=True)
        except OSError:
            pass
        cfg = load_config(_wrap(CONFIG_PATH), DEFAULTS)

    id_priv = _wrap(KEYS_DIR / "identity.key")
    id_pub = _wrap(KEYS_DIR / "identity.pub.key")
    try:
        identity = IdentityKey.load_or_generate(id_priv, id_pub)
    except VaultError:
        logger.warning("identity unreadable (tampered or wrong key) — "
                       "generating a fresh one")
        for p in (id_priv, id_pub):
            try:
                p.unlink(missing_ok=True)
            except OSError:
                pass
        identity = IdentityKey.load_or_generate(
            _wrap(KEYS_DIR / "identity.key"),
            _wrap(KEYS_DIR / "identity.pub.key"))
    if args.name:
        cfg["identity"]["name"] = args.name

    # Stable routing id: config > CLI > short hash of the identity pubkey.
    client_id = (
        args.client_id
        or (cfg["client"].get("name") or "").strip()
        or identity.public_bytes.hex()[:12]
    )

    node_host = cfg["node"]["host"]
    node_port = int(cfg["node"]["port"])
    if args.node:
        try:
            host, port = split_host_port(args.node)
        except ValueError:
            host, port = None, None
        if host:
            node_host = host
        if port is not None:
            node_port = port

    trust = TrustStore(_wrap(DATA_DIR / "trust.json"), logger=logger)

    eng = cfg["engine"]
    engine = Engine(
        default_concurrency=int(eng["default_concurrency"]),
        max_concurrency=int(eng["max_concurrency"]),
        queue_size=int(eng["queue_size"]),
        on_full=str(eng["on_full"]),
        metrics_interval_s=float(eng["metrics_interval_s"]),
        logger=logger,
    )
    load_plugins(logger=logger)

    worker = ClientWorker(
        engine,
        client_id=client_id,
        identity=identity,
        trust=trust,
        node_host=node_host,
        node_port=node_port,
        metrics_interval_s=float(eng["metrics_interval_s"]),
        base_reconnect_s=float(cfg["reconnect"]["base_s"]),
        max_reconnect_s=float(cfg["reconnect"]["max_s"]),
        logger=logger,
        data_dir=DATA_DIR,
        self_path=daemon.packaged_executable(),
    )

    print(BANNER)
    logger.info(
        f"client '{cfg['identity']['name']}' client_id={client_id} "
        f"→ node {node_host}:{node_port}"
    )
    logger.info(f"methods: {', '.join(list_methods())}")

    asyncio.run(_run(worker))


async def _run(worker: ClientWorker) -> None:
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, worker.request_stop)
        except NotImplementedError:  # pragma: no cover
            pass
    await worker.run()


if __name__ == "__main__":
    main()
