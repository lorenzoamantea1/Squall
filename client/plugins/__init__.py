"""Drop-in attack plugins for the client engine.

The loader scans this package's directory for ``*.py`` modules and imports
each one; every module registers its methods into the engine registry at
import time::

    # client/plugins/minecraft.py
    from client.engine.methods import method

    @method("MCPING")
    async def mc_ping_flood(ctx): ...

Ship your own plugin by dropping a file in ``client/plugins/`` — nothing else
needs to change.
"""
from __future__ import annotations

import importlib
import pkgutil

from core import get_logger


def load_plugins(logger=None, package: str = "client.plugins") -> list[str]:
    """Import every plugin module in *package*; returns the loaded names."""
    log = logger or get_logger("client.plugins")
    try:
        pkg = importlib.import_module(package)
    except ImportError:
        return []
    loaded: list[str] = []
    for mod_info in pkgutil.iter_modules(pkg.__path__):
        name = mod_info.name
        if name.startswith("_"):
            continue
        try:
            importlib.import_module(f"{package}.{name}")
            loaded.append(name)
            log.debug(f"loaded plugin {name}")
        except Exception as exc:
            log.warning(f"plugin {name} failed to load: {exc!r}")
    if loaded:
        log.info(f"plugins loaded: {', '.join(loaded)}")
    return loaded
