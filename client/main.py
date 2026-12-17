#!/usr/bin/env python3
"""Client entry point — join a node and run the flood engine.

    python client/main.py                    # join 127.0.0.1:547
    python client/main.py --node 10.0.0.5:547 --name client-7 --debug
    python client/main.py --background       # hidden, starts with the machine
    python client/main.py --autostart install

Bootstraps ``sys.path`` to the ``squall/`` root, loads
``client/data/client.toml`` (auto-created), the Ed25519 identity in
``client/data/keys/`` and the TOFU trust store, loads attack plugins, builds
the engine + worker and runs until SIGINT/SIGTERM.

``--background`` (alias ``--daemon``) detaches from the terminal — see
:mod:`client.daemon`; ``--autostart`` installs/removes/reports the
start-at-login entry (Windows Run key / Linux systemd-user or XDG).
"""
from __future__ import annotations

import argparse
import asyncio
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
from client.worker import ClientWorker  # noqa: E402

def _component_dir() -> pathlib.Path:
    """``client/`` in a source tree, or next to a packaged executable.

    PyInstaller onefile runs from ``sys.executable`` (its own binary) and
    zipapp runs from inside the ``.pyz`` archive; neither has a writable
    ``client/data`` next to the code, so packaged builds keep identity,
    trust and config beside the executable instead.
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
DATA_DIR = COMPONENT_DIR / "data"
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
             "away — output lands in data/client.log",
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
        daemon.write_pid(pid_path)
    try:
        _run_client(args)
    finally:
        if background_child:
            daemon.remove_pid(pid_path)


def _run_client(args: argparse.Namespace) -> None:
    cfg = load_config(CONFIG_PATH, DEFAULTS)
    logger = get_logger("client", debug=args.debug)

    identity = IdentityKey.load_or_generate(
        KEYS_DIR / "identity.key", KEYS_DIR / "identity.pub.key"
    )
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

    trust = TrustStore(DATA_DIR / "trust.json", logger=logger)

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
