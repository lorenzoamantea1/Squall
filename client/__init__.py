"""Squall client — the worker / flood engine.

The client is the hub-and-spoke *client* reborn. It connects to a node over the
``core`` protocol, receives routed COMMANDs (attacks, exec, payloads) and
does the work with the rebuilt flood engine in :mod:`client.engine`:

* :mod:`client.engine.scheduler` — bounded worker pool + token-bucket rate
  limiting + AIMD adaptive concurrency + bounded-queue backpressure.
* :mod:`client.engine.methods`   — attack surfaces behind a plugin registry
  (HTTP/1.1, multiplexed H2, WS, slowloris, TCP churn, UDP, ICMP, DNS,
  scapy custom crafting).
* :mod:`client.engine.metrics`   — per-attack ``core.MetricsSnapshot`` collector.
* :mod:`client.plugins`          — drop-in protocol plugins (minecraft).

``client/main.py`` is the entry point; ``client/worker.py`` owns the node
connection (self-healing reconnect, REDIRECT, register) and the command
loop. A client never imports controller or node — only ``core`` and ``client.*``.
"""
