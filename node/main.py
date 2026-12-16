#!/usr/bin/env python3
"""Squall node — entry point.

Boots the mesh node: loads/creates the identity, the TOFU trust store and
``node/data/node.toml`` (auto-created from :data:`DEFAULTS`), merges CLI
overrides, builds the server + mesh, prints a banner and runs until
SIGINT/SIGTERM (graceful: GOODBYE + close + join).

Runs from *any* working directory (bootstraps ``squall/`` onto sys.path).
"""
from __future__ import annotations

import argparse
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

from node.server import DEFAULTS, NodeServer  # noqa: E402

COMPONENT_DIR = pathlib.Path(__file__).resolve().parent
DATA_DIR = COMPONENT_DIR / "data"
KEYS_DIR = DATA_DIR / "keys"
CONFIG_PATH = DATA_DIR / "node.toml"
TRUST_PATH = DATA_DIR / "trust.json"


def parse_peers(text: str) -> list[str]:
    """``--peers host:port,host:port`` -> list, preserving order, deduped."""
    out: list[str] = []
    for item in text.split(","):
        item = item.strip()
        if not item:
            continue
        try:
            host, port = split_host_port(item)
        except ValueError:
            host, port = None, None
        if not host or port is None:
            raise argparse.ArgumentTypeError(f"bad peer address {item!r} (want host:port)")
        if item not in out:
            out.append(item)
    return out


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="node",
        description="Squall node — the mesh node / relay.",
    )
    ap.add_argument("--host", help=f"bind host (default {DEFAULTS['server']['host']})")
    ap.add_argument("--port", type=int, help=f"bind port (default {DEFAULTS['server']['port']})")
    ap.add_argument("--name", help=f"identity name / node_id (default {DEFAULTS['identity']['name']!r})")
    ap.add_argument("--peers", help="mesh peers, comma-separated host:port "
                                    "(merged with [mesh] peers from node.toml)")
    ap.add_argument("--debug", action="store_true", help="debug logging")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    cfg = load_config(CONFIG_PATH, DEFAULTS)  # auto-creates node.toml
    if args.host:
        cfg["server"]["host"] = args.host
    if args.port is not None:
        cfg["server"]["port"] = args.port
    if args.name:
        cfg["identity"]["name"] = args.name
    if args.peers:
        merged = [str(p) for p in (cfg.get("mesh") or {}).get("peers") or []]
        for p in parse_peers(args.peers):
            if p not in merged:
                merged.append(p)
        cfg.setdefault("mesh", {})["peers"] = merged

    log = get_logger("node", debug=args.debug)

    identity = IdentityKey.load_or_generate(KEYS_DIR / "identity.key",
                                            KEYS_DIR / "identity.pub.key")
    trust = TrustStore(TRUST_PATH, log)

    try:
        server = NodeServer(identity=identity, cfg=cfg, trust=trust, logger=log)
    except Exception as e:
        log.error(str(e))
        return 1

    def _sig(_signum, _frame):
        server.request_stop()

    signal.signal(signal.SIGINT, _sig)
    signal.signal(signal.SIGTERM, _sig)

    server.start()

    peers = (cfg.get("mesh") or {}).get("peers") or []
    banner = (
        "\n"
        "  S Q U A L L  ·  M A S T\n"
        f"    name     {server.name}\n"
        f"    bind     {server.bind_addr}   (report {server.report_addr})\n"
        f"    identity {identity.public_b64()[:16]}…\n"
        f"    peers    {', '.join(peers) if peers else '(none — will learn via gossip)'}\n"
        "  press Ctrl-C to stop\n"
    )
    print(banner, flush=True)
    log.info("node up — serving controller + client + mesh on one listener")

    server.run_until_stopped()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
