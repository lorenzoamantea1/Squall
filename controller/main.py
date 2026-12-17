"""Controller entry point — operator shell + web dashboard + campaigns + metrics.

Run modes (default ``--both``):

* ``--shell``  prompt_toolkit operator shell only (no fastapi needed).
* ``--api``    FastAPI/uvicorn dashboard only.
* ``--both``   shell on a worker thread + uvicorn on the main thread.

Bootstraps ``sys.path`` to the squall/ root so every component runs from any
working directory.
"""
from __future__ import annotations

import sys
import pathlib

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import argparse  # noqa: E402
import threading  # noqa: E402

from core import (  # noqa: E402
    IdentityKey,
    TrustStore,
    get_logger,
    load_config,
)

from controller.api import FASTAPI_AVAILABLE, create_app  # noqa: E402
from controller.campaigns import CampaignManager  # noqa: E402
from controller.commands import CommandProcessor  # noqa: E402
from controller.controller import Controller, node_hosts  # noqa: E402
from controller.shell import Shell  # noqa: E402
from controller.store import Store  # noqa: E402

COMPONENT_DIR = pathlib.Path(__file__).resolve().parent
DATA_DIR = COMPONENT_DIR / "data"
KEYS_DIR = DATA_DIR / "keys"
CONFIG_PATH = DATA_DIR / "controller.toml"

DEFAULTS = {
    "identity": {"name": "controller-1"},
    "role": {"default": "admin"},
    "nodes": {"hosts": ["127.0.0.1:547"]},
    "dashboard": {"host": "127.0.0.1", "port": 8080},
    "operators": {"users": {}},
    "prometheus": {"enabled": True},
    "rollup": {"interval_s": 60},
    "api": {"token": ""},          # shared secret for the dashboard; "" = open
    "fleet": {"merge": "worst"},   # worst|mean — fan-out percentile fold
}

BANNER = r"""
   ___ _                      _ _
  / __| |_   _ __ _  __ _.__| | |
  \__ \ | | / _` |/ _` / _` | | |
  |___/ \_,_\__,_|\__,_\__,_|_|_|   ⛈  the storm answers
"""


def parse_args(argv=None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="controller", description="Squall controller — the fleet controller")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--shell", action="store_true",
                      help="operator shell only (no dashboard)")
    mode.add_argument("--api", action="store_true",
                      help="dashboard only (no shell)")
    mode.add_argument("--both", action="store_true",
                      help="shell + dashboard (default)")
    p.add_argument("--role", choices=["viewer", "operator", "admin"],
                   default=None, help="override the configured role")
    p.add_argument("--host", default=None,
                   help="dashboard host (overrides controller.toml)")
    p.add_argument("--port", type=int, default=None,
                   help="dashboard port (overrides controller.toml)")
    p.add_argument("--debug", action="store_true", help="debug logging")
    p.add_argument("--build-client", action="store_true",
                   help="package the client into a standalone executable and exit")
    p.add_argument("--out", default="build",
                   help="build output directory for --build-client (default build)")
    p.add_argument("--client-name", default="hostworker",
                   help="artifact name for --build-client (default hostworker — "
                        "svchost-style disguise; it also drives the data-dir "
                        "and autostart naming at runtime)")
    p.add_argument("--backend", choices=["auto", "pyinstaller", "nuitka",
                                         "zipapp"],
                   default="auto",
                   help="packager for --build-client (default auto: "
                        "pyinstaller → nuitka → zipapp; zipapp is the "
                        "deterministic stdlib build)")
    p.add_argument("--node", action="append", default=None,
                   metavar="HOST:PORT",
                   help="node address baked into the built client (repeatable; "
                        "default: the controller.toml nodes)")
    return p.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    logger = get_logger("controller", debug=args.debug)

    if args.build_client:
        from controller.build import build_client
        cfg = load_config(CONFIG_PATH, DEFAULTS)
        nodes = args.node or node_hosts(cfg)
        path = build_client(args.out, backend=args.backend,
                            name=args.client_name, nodes=nodes)
        print(f"built {path}")
        return 0

    cfg = load_config(CONFIG_PATH, DEFAULTS)
    identity = IdentityKey.load_or_generate(
        KEYS_DIR / "identity.key", KEYS_DIR / "identity.pub.key")
    trust = TrustStore(DATA_DIR / "trust.json", logger)
    controller_id = cfg["identity"]["name"]
    role = args.role or cfg["role"]["default"]

    store = Store(DATA_DIR / "squall.db")
    controller = Controller(cfg, identity, trust, store=store,
                            controller_id=controller_id, logger=logger)
    campaigns = CampaignManager(store, controller, logger)

    host = args.host or cfg["dashboard"]["host"]
    port = args.port or int(cfg["dashboard"]["port"])
    api_token = str((cfg.get("api") or {}).get("token", "") or "").strip()

    if args.shell:
        shell_mode, api_mode = True, False
    elif args.api:
        shell_mode, api_mode = False, True
    else:  # --both (default)
        shell_mode = api_mode = True

    print(BANNER)
    print(f"  controller id : {controller_id}")
    print(f"  role          : {role}")
    print(f"  nodes         : {', '.join(node_hosts(cfg)) or '(none configured)'}")
    if api_mode:
        print(f"  dashboard     : http://{host}:{port}")
        if api_token:
            print(f"  token         : {api_token}  "
                  f"(open http://{host}:{port}/?token={api_token})")
        if not FASTAPI_AVAILABLE:
            print("  (fastapi/uvicorn missing — dashboard disabled)")
    print()

    controller.start()
    campaigns.start()

    processor = CommandProcessor(
        controller, store, campaigns, cfg, trust,
        role=role, logger=logger,
        # The shell's connect/build re-read the config file: the operator
        # may have edited controller.toml while the controller was running
        # (the startup snapshot above stays for everything else — the
        # Controller's own node links keep it too, no restart semantics).
        reload_config=lambda: load_config(CONFIG_PATH, DEFAULTS),
    )
    shell = Shell(processor, logger=logger)

    stop_event = threading.Event()

    def shutdown(source: str) -> None:
        if stop_event.is_set():
            return
        stop_event.set()
        logger.info(f"shutdown ({source})")
        shell.stop()
        campaigns.shutdown()
        controller.stop()
        store.close()

    # -- dashboard (uvicorn owns the main thread) ---------------------------- #
    server = None
    if api_mode and FASTAPI_AVAILABLE:
        import uvicorn
        app = create_app(controller, store, campaigns, cfg)
        config = uvicorn.Config(app, host=host, port=port, log_level="info",
                                access_log=False)
        server = uvicorn.Server(config)

        def on_quit():
            server.should_exit = True

        processor.on_quit = on_quit

        def run_server():
            try:
                server.run()  # installs its own SIGINT/SIGTERM handling
            finally:
                shutdown("uvicorn stopped")

        if shell_mode:
            shell_thread = threading.Thread(
                target=shell.run, name="controller-shell", daemon=True)
            shell_thread.start()
            run_server()
            shell_thread.join(timeout=2)
        else:
            run_server()
    else:
        # -- shell only ------------------------------------------------------- #
        import signal

        def on_sigint(signum, frame):
            raise KeyboardInterrupt

        signal.signal(signal.SIGINT, on_sigint)
        try:
            signal.signal(signal.SIGTERM, on_sigint)
        except (ValueError, AttributeError):
            pass
        try:
            shell.run()
        except KeyboardInterrupt:
            pass
        shutdown("shell exited")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
