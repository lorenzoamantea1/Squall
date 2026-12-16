"""Squall controller — the fleet controller.

The controller is the wheel: it owns every node connection (self-healing), keeps
the ``client_id → node_id`` roster, routes COMMANDs, collects RESPONSE/METRICS,
tracks attacks, fires campaigns from SQLite-backed schedules, and serves a
live web dashboard (FastAPI + SSE + Prometheus) beside a prompt_toolkit
operator shell with role gating (viewer < operator < admin).

Modules:

* :mod:`controller.controller`  — node links, roster, command routing, metrics.
* :mod:`controller.commands`    — shell command parse + dispatch.
* :mod:`controller.shell`       — prompt_toolkit shell (thread-safe, input() fallback).
* :mod:`controller.api`         — FastAPI dashboard + SSE + Prometheus endpoint.
* :mod:`controller.campaigns`   — named attack plans + scheduler thread.
* :mod:`controller.store`       — SQLite persistence (campaigns/runs/rollups).
* :mod:`controller.main`        — entry point (``--shell`` / ``--api`` / ``--both``).

Run ``python controller/main.py`` from anywhere; data lives under ``controller/data/``.
"""