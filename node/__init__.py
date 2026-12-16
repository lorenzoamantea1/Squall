"""Squall node — the mesh node / relay.

A TCP server (default ``0.0.0.0:547``) that accepts **controller**, **client** and
**node** (mesh) roles on one listener, serves clients (roster + relay),
gossip-meshes with peer nodes, and self-heals (keepalive, REDIRECT
failover, peer reconnect with backoff + jitter).

Modules:

* :mod:`node.main`    — entry point: argparse, identity, config, signals.
* :mod:`node.server`  — ``NodeServer``: listener, conn registry, ROSTER
  push, COMMAND routing (local deliver / mesh relay), keepalive.
* :mod:`node.mesh`    — ``Mesh``: peer connections, MESH gossip,
  ``client_id -> node_id -> host:port`` knowledge, orphan/failover.

Only ``core`` is imported from outside this package (never controller/client).
"""