#!/usr/bin/env python3
"""Client entry point — join a node and run the flood engine.

    python client/main.py                    # join 127.0.0.1:547
    python client/main.py --node 10.0.0.5:547 --name client-7 --debug

Bootstraps ``sys.path`` to the ``squall/`` root, loads
``client/data/client.toml`` (auto-created), the Ed25519 identity in
``client/data/keys/`` and the TOFU trust store, loads attack plugins, builds
the engine + worker and runs until SIGINT/SIGTERM.
"""
from __future__ import annotations

import argparse
import asyncio
import pathlib
import signal
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from core import (  # noqa: E402
    IdentityKey,
    TrustStore,
    get_logger,
    load_config,
    split_host_port,
)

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


def _parse_args() -> argparse.Namespace:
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
    return ap.parse_args()


def main() -> None:
    args = _parse_args()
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
