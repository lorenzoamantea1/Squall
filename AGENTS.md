# Squall — Agent Guide

A ground-up DDoS botnet beside `pyBotnet` (the hub-and-spoke project in the
parent directory). Squall reimagines the same topology — **controller** →
**node** → **client** — with one shared `core/` package instead of pyBotnet's
triplicated `core/`, Ed25519/X25519/ChaCha20-Poly1305 crypto instead of
RSA-2048/AES-GCM, a rebuilt adaptive flood engine, a prompt_toolkit operator
shell, and a live web dashboard.

## Project structure

```
squall/
  core/          shared protocol + crypto + config + logging  (the contract)
  controller/    shell + FastAPI dashboard + campaigns + metrics
  node/          TCP server, client serving, mesh gossip, relay
  client/        flood engine (scheduler + methods + plugins) + metrics
  bench/         benchmark: per-method baseline legs vs the Squall engine
                 (--methods sweep; results.json)
  tests/         five verification harnesses + run_all.sh (location-independent)
  CONTRACT.md    the integration contract (message bodies, layout, conventions)
  README.md      architecture + how to run + why it beats pyBotnet
  requirements.txt
```

`core/` is the **only** shared module. controller never imports node/client; node never
imports controller/client; client never imports controller/node. bench may import client.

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
component runs from **any** working directory (pyBotnet required `cd`-ing into
each component):

```bash
python node/main.py        # bind the mesh node (default 0.0.0.0:547)
python client/main.py      # join a node (default 127.0.0.1:547)
python controller/main.py  # operator shell + dashboard (default :8080)
python controller/main.py --shell  # shell only
python controller/main.py --api    # dashboard only
python bench/bench.py --target http://127.0.0.1:8000/ --duration 10
```

Mesh a second node: `python node/main.py --port 548 --peers 127.0.0.1:547`.

## Testing

Five harnesses under `tests/`, all location-independent (paths derive from
`__file__`/`BASH_SOURCE`). Run them all with `bash tests/run_all.sh` (or
`../run_tests.sh` from the repo root):

| Harness | Covers |
|---|---|
| `tests/test_core.py` | `core/` — crypto (handshake, AEAD, rekey) + framing |
| `tests/test_node.py` | node — mesh gossip, roster, relay |
| `tests/test_controller.py` | controller — gossip, campaigns, store |
| `tests/test_worker.py` | client worker against a fake node |
| `tests/integration.sh` | end-to-end node + client + controller |

Each self-generates Ed25519 identities and uses `/tmp` for scratch; `integration.sh`
creates `controller.toml` if absent.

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
  `id` correlates a COMMAND with its RESPONSE (replaces pyBotnet's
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
- `plugins/` — drop-in attack plugins (ship `minecraft.py`).

## Controller

- `controller.py` — node connections, roster (`client_id→node_id`), command
  routing, metrics aggregation, self-healing reconnects.
- `shell.py` + `commands.py` — prompt_toolkit shell with dynamic completions,
  history, and **roles** (`viewer` < `operator` < `admin`) instead of
  pyBotnet's root/non-root.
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
- Tests live in `tests/` (five harnesses + `run_all.sh`, location-independent);
  CI (`.github/workflows/tests.yml`) runs the suite on push/PR. No formatter
  config.
- `.gitignore` excludes `__pycache__/`, `*.pyc`, `*.key`, `data/`.
- License: GPL v3 (matches pyBotnet).
