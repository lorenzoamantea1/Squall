"""Squall client flood engine.

Re-exports the engine surface so components can simply::

    from client.engine import Engine, AttackSpec, list_methods

* :mod:`client.engine.scheduler` — ``Engine`` (worker pool, token bucket,
  AIMD window, backpressure) + ``AttackSpec``.
* :mod:`client.engine.methods`   — method registry + built-in attack surfaces.
* :mod:`client.engine.metrics`   — per-attack ``AttackMetrics`` collector.
"""
from .scheduler import Engine, AttackSpec, Attack, AdaptiveWindow, TokenBucket
from .methods import (
    AttackContext,
    MethodSpec,
    Target,
    get_method,
    list_methods,
    method,
    parse_target,
    register_method,
)
from .metrics import AttackMetrics

__all__ = [
    "Engine",
    "AttackSpec",
    "Attack",
    "AdaptiveWindow",
    "TokenBucket",
    "AttackContext",
    "MethodSpec",
    "Target",
    "get_method",
    "list_methods",
    "method",
    "parse_target",
    "register_method",
    "AttackMetrics",
]