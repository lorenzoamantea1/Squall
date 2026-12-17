# Squall — Agent Guide

A ground-up DDoS botnet in the hub-and-spoke shape — **controller** →
**node** → **client** — with one shared `core/` package instead of a
triplicated one, Ed25519/X25519/ChaCha20-Poly1305 crypto instead of
RSA-2048/AES-GCM, a rebuilt adaptive flood engine, a prompt_toolkit operator
shell, and a live web dashboard.

## Project structure

```
squall/
  core/          shared protocol + crypto + config + logging  (the contract)
  controller/    shell + FastAPI dashboard + campaigns + metrics + client build
  node/          TCP server, client serving, mesh gossip, relay
  client/        flood engine (scheduler + methods + plugins) + metrics
                 + daemon/autostart (client/daemon.py — background service)
                 + footprint encryption (client/vault.py — hidden data dir
                 + per-file vault)
  CONTRACT.md    the integration contract (message bodies, layout, conventions)
  README.md      architecture + how to run + design rationale
  requirements.txt
```

`core/` is the **only** shared module. controller never imports node/client; node never
imports controller/client; client never imports controller/node.

## Setup

```bash
pip install -r requirements.txt
# cryptography, aiohttp, h2, scapy, fastapi, uvicorn, prompt_toolkit
```

No manual key copying. Each component auto-generates an Ed25519 identity in
`<component>/data/keys/` and writes `<component>/data/<component>.toml` with
defaults on first run. Trust is TOFU (`<component>/data/trust.json`).

## Running

Every `main.py` bootstraps `sys.path` to the `squall/` root itself, so each
component runs from **any** working directory:

```bash
python node/main.py        # bind the mesh node (default 0.0.0.0:547)
python client/main.py      # join a node (default 127.0.0.1:547)
python client/main.py --background        # hidden background client
python client/main.py --autostart install # start at login (Run key / systemd-user / XDG)
# a BUILT client (hostworker) does both by default: a bare run = hidden
# + autostart installed (self-healing); --foreground escapes to the run
python controller/main.py  # operator shell + dashboard (default :8080)
python controller/main.py --shell  # shell only
python controller/main.py --api    # dashboard only
```

Mesh a second node: `python node/main.py --port 548 --peers 127.0.0.1:547
--name node-2` (duplicate names still route — the receiver attributes the
peer's clients to it — but gossip warns about the clash).

Package the client (controller owns the build): `python controller/main.py
--build-client [--out build] [--client-name X] [--backend
auto|pyinstaller|nuitka|zipapp] [--node HOST:PORT]` or the shell `build
[out-dir] [backend] [--name=X] [--node HOST:PORT]` — default artifact
`build/hostworker` (svchost-style disguise);
auto picks pyinstaller → nuitka → zipapp, first installed; nuitka onefile on
Linux needs `patchelf`; the zipapp fallback is an encrypted container
(plaintext bootstrap + the encrypted zipapp payload embedded in it),
runnable with plain `python hostworker` and zero extra files. Packaged
clients keep identity/trust/config/log in the user data dir (hidden fallback
beside the executable when read-only), encrypted per file under a hidden
0600 keyfile; source trees keep plaintext `client/data`.
Every build bakes the controller's configured nodes (or the `--node`
override) into the client as its default connection target — the generated,
gitignored `client/_build_defaults.py`, shipped by all three backends; the
client tries them in order with failover, and `client.toml` / `--node`
always win (an empty list leaves `127.0.0.1:547` — the client's own
default — to resolve).

## Protocol (in `core/`)

- **Framing:** `[4B BE len][8B BE seq][12B nonce][ciphertext+tag]`. The seq is
  bound into the AEAD AAD; `epoch = seq // 65536` selects the
  ChaCha20-Poly1305 key, so **key rotation is counter-based and needs no extra
  messages** (forward secrecy across the whole session).
- **Handshake** (`core.handshake`): plaintext hello (Ed25519 identity +
  ephemeral X25519 + role + optional display `name`) → X25519 ECDH → HKDF-
  SHA256 master (salt = sorted identity pubs) → mutual Ed25519 signature over
  an order-independent transcript → TOFU trust check. Returns a live
  `Connection` (`.peer_name` exposes the hello name).
- **Envelope:** `{"type": MsgType, "id": str|null, "ts": float, "body": {...}}`.
  `id` correlates a COMMAND with its RESPONSE (replaces
  drain-stale-responses).
- **One listener, many roles:** node accepts controller + client + node (mesh) on the
  same port, dispatching by the hello `role`.

## Message types (`core.MsgType`)

`AUTH`, `AUTH_ACK`, `PING`, `PONG`, `ERROR`, `GOODBYE`, `REDIRECT` (node→client
reconnect), `ROSTER` (node→controller client list), `COMMAND` (controller→node→client),
`RESPONSE` (client→node→controller, correlated by `id`), `METRICS` (client/node→controller),
`MESH` (node↔node gossip). Bodies are documented in `CONTRACT.md` §4.

## Flood engine (`client/engine/`)

- `scheduler.py` — worker pool + **token-bucket rate limiter** per target +
  **AIMD adaptive concurrency** (grow on success, halve on timeout/error/latency
  spike) + **backpressure** (bounded queue, `shed|block`).
- `methods.py` — attack surfaces behind a plugin registry (`@method("GET")`):
  HTTP/1.1 GET/POST/PUT/DELETE/HEAD, multiplexed H2, WS, slowloris, TCP
  SYN/ACK/FIN/RST churn, UDP, ICMP, DNS amp, scapy custom packet crafting.
- `metrics.py` — per-attack `MetricsSnapshot` (counters, gauges, latency
  histogram) pushed to the controller every ~2 s + on completion.
- `plugins/` — drop-in attack plugins (loader scans the dir; ships empty).

## Controller

- `controller.py` — node connections, roster (`client_id→node_id`), command
  routing, metrics aggregation, self-healing reconnects.
- `shell.py` + `commands.py` — prompt_toolkit shell with dynamic completions,
  history, and **roles** (`viewer` < `operator` < `admin`) instead of
  root/non-root by OS user.
- `api.py` + `web/` — FastAPI dashboard: SSE `/events`, REST `/api/*`,
  Prometheus `/metrics`; vanilla JS + Canvas/SVG frontend (no CDN, no build).
- `campaigns.py` + `store.py` — SQLite campaigns + scheduler + 1-minute
  metrics rollups (`controller/data/squall.db`).

## Conventions

- Python ≥ 3.11. stdlib first (`asyncio`, `sqlite3`, `tomllib`, `json`,
  `statistics`, `threading`, …); third-party only as in `requirements.txt`.
- Logging via `core.get_logger(name)`; config via `core.load_config`
  (auto-create); trust via `core.TrustStore`.
- No `input()` in library code (the shell owns stdin). Graceful SIGINT/SIGTERM.
- scapy may need root for raw sockets — degrade gracefully.
- Tests live in `tests/` (five harnesses + `run_all.sh`, location-independent)
  and are **local-only** — gitignored, so the published repo ships without
  them; run `bash tests/run_all.sh` from a checkout that has them. No
  formatter config.
- `.gitignore` excludes runtime state (`data/`, `__pycache__/`, `*.pyc`,
  `*.key`, `.screenshot.png`), build outputs (`dist/`, `build/`, `*.spec`)
  and the local-only `tests/` + `.github/` (AGENTS.md is gitignored but
  tracked).
- License: GPL v3.
