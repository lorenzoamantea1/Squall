# Squall — integration contract

This file is the single source of truth the three components (`controller`,
`node`, `client`) agree on. Read it together with the `core/` package
(`core/crypto.py`, `core/frame.py`, `core/protocol.py`, `core/metrics.py`,
`core/config.py`, `core/log.py`). Everything here is already implemented in
`core/`; the components consume it.

---

## 0. What Squall is

A storm-fleet DDoS botnet in the hub-and-spoke shape:

| Component | Role |
|---|---|
| **controller** | the wheel — commands the fleet |
| **node** | the rigging — relays signals, forms a mesh |
| **client** | the sails — do the work (floods) |

Three independently runnable components, sharing one
`core/` package (the protocol *must* match, so it is written once — a
deliberate departure from a triplicated `core/`).

---

## 1. Layout & how to run

```
squall/
  core/            shared protocol + crypto + config + logging  (done)
  controller/      shell + FastAPI dashboard + campaigns + metrics
  node/            TCP server, client serving, mesh gossip, relay
  client/          flood engine (scheduler + methods + plugins) + metrics
  CONTRACT.md      this file
  README.md        architecture + how to run + design rationale
  requirements.txt
```

**Running anything:** every `main.py` bootstraps `sys.path` to the `squall/`
root itself, so components run from *any* working directory (an upgrade over
the `cd`-into-each-component workflow):

```bash
python node/main.py        # bind the mesh node
python client/main.py      # join a node
python controller/main.py  # operator shell + dashboard
```

Each component resolves its own `data/` absolutely:

```python
COMPONENT_DIR = pathlib.Path(__file__).resolve().parent
DATA_DIR      = COMPONENT_DIR / "data"
KEYS_DIR      = DATA_DIR / "keys"
CONFIG_PATH   = DATA_DIR / "<component>.toml"
TRUST_PATH    = DATA_DIR / "trust.json"
```

`data/keys/identity.{key,pub.key}` (Ed25519) are auto-generated on first run
(`IdentityKey.load_or_generate`). `data/<component>.toml` is auto-written with
defaults on first run (`core.config.load_config`). `data/trust.json` is the TOFU
store. **No manual key copying** — a fresh checkout just runs.

Add an `__init__.py` to `controller/`, `node/`, `client/`, `core/`, and their
subpackages (`client/engine/`, `client/plugins/`) so they import cleanly after
the `sys.path` bootstrap.

---

## 2. Identities & names

Each component has a stable **name** used as its routing id:

```toml
[identity]
name = "controller-1"        # fixed per-component default; override here or --name
```

- `node_id` / `client_id` / `controller_id` = these names.
- A client's `client_id` is stable across reconnects (campaigns + routing depend
  on it). Default = short hash of its identity pubkey; override in `client.toml`.
- Trust is TOFU (`core.config.TrustStore`): first contact pins the identity; a
  changed identity for a known address logs a warning. No prompts, no copying.

---

## 3. Core transport (already in `core/`)

- **Framing:** `[4B BE len][8B BE seq][12B nonce][ciphertext+tag]`. The seq is
  bound into the AEAD AAD; `epoch = seq // REKEY_EVERY` selects the
  ChaCha20-Poly1305 key, so **key rotation is counter-based and needs no extra
  messages** (forward secrecy across the session).
- **Handshake** (`core.protocol.handshake`): plaintext `hello` (Ed25519 identity
  + ephemeral X25519 + role + optional display `name`) → X25519 ECDH → HKDF
  master (salt = sorted identity pubs) → mutual Ed25519 signature over an
  order-independent transcript → TOFU trust check. Returns a live
  `Connection`. `timeout=` bounds the whole exchange (a silent peer raises
  instead of hanging the connector).
- **Connection** (`core.frame.Connection`): `.send(obj)` / `.recv()` over JSON
  envelopes; monotonic seq + `ReplayWindow` (2048 slots) give replay
  protection; `.close()`, `.peername`, `.peer_name` (the hello `name`, when
  the peer sent one), `.sock`.
- **Envelope:** `{"type": MsgType, "id": <str|null>, "ts": float, "body": {...}}`
  via `core.protocol.envelope`. `id` correlates a COMMAND with its RESPONSE
  (replaces drain-stale-responses).

---

## 4. Message bodies (the routing contract)

`MsgType` values and their `body` shapes. `id` is on the envelope, not the body.

### ROSTER — node → controller (push on change + every ~15 s)
```json
{"node_id": "node-1",
 "clients": [{"client_id": "client-a", "addr": "127.0.0.1:5555",
              "since": 1731600000.0, "load": 0.3}]}
```
Controller maintains `client_id → node_id`. Also used to draw the topology.

### COMMAND — controller → node (→ client), routed by `target_client`
```json
{"kind": "attack",                      // attack | exec | payload | stop | ping |
                                        //   shutdown | detach | destroy | register
 "target_client": "client-a",
 "attack_id": "att-<uuid>",             // attack / stop
 "method": "GET", "url": "http://t/",   // attack
 "duration": 30, "concurrency": 100, "rate": 0,
 "options": {"burst": 16, "hold_ms": 50},  // attack — engine-side knobs
 "cmd": "uptime",                       // exec
 "payload": "sysinfo", "args": {}}      // payload
```
Controller looks up `target_client → node_id` and sends to that node. The node
delivers to the client if local; otherwise it **relays via MESH** to the peer node
that serves the client. The client replies with RESPONSE (same envelope `id`).

`options` is the engine-side attack dict (burst / hold_ms / size / src /
proto / flags / payload — see §5): the worker passes it straight to
`AttackSpec.options`; the API/dashboard sets it, the shell's attack-start
grammar does not expose it. `rate` is req/s as a **float** (0 = unlimited).

Per-client lifecycle kinds — the shell's `stop` / `detach` / `destroy` and
`POST /api/clients/{id}/stop|detach|destroy` — each reply
`{"kind": …, "status": "ok", "client_id": …}` and then diverge: `shutdown`
exits gracefully (the request_stop path); `detach` keeps the client running
standalone (GOODBYE reason `detach`, no reconnect — in-flight attacks finish,
nothing is tracked until the machine ends it); `destroy` disconnects,
removes the client's startup entry (Run key / systemd-user unit / XDG
desktop — unregistered *without* a stop job, since the client IS the
service and is about to exit) and wipes its resolved data footprint
(including the vault keyfile) — plus its own artifact (and any container
sidecar) when packaged (GOODBYE reason `destroy`). `register` is the
client's own first frame after
handshake — `COMMAND{"kind": "register", "client_id": …}`: the node learns
the client_id there, pushes ROSTER, and does *not* relay it; it acks with
`RESPONSE{"status": "ok", "client_id": …, "node_id": …}` (echoing the
envelope id). A register without `client_id` derives one from the client's
identity pubkey (first 12 hex), mirroring §2's default. Not a controller
command.

`target_client = "all"` (the dashboard default, `attack start all …` in the
shell, campaign spec client `all`) fans the attack out: the controller sends one
COMMAND per roster client under a **shared attack_id**; every client streams its
own METRICS and the controller merges them into a fleet view (counters, gauges
and rates sum; p95/p99 take the worst client). `stop` goes to every participant;
the attack record flips to a terminal status only once all of them answered.
Fan-out targets that never answer are recorded per client: `"unreachable"`
when no node could be reached at dispatch time, `"lost"` when a participant
goes silent mid-attack (stale > 45 s). The fleet attack itself goes `lost`
once *every* participant is lost; a target unreachable on **every** node makes
`attack start` fail outright (ControllerError) instead of running empty.

### RESPONSE — client → node → controller (correlates to COMMAND via envelope `id`)
```json
{"attack_id": "att-<uuid>", "status": "ok",   // ok | error | stopped | lost |
                                        //   not_found (stop: not running here)
 "result": {"sent": 12345, "ok": 12300, "p95_ms": 12.3}, "error": null}
```
Attacks reply when they finish/stop; exec/payload reply immediately.
shutdown/detach/destroy reply immediately with `{"kind": …, "status": "ok",
"client_id": …}`.

### METRICS — client → node → controller (every ~2 s while an attack runs + final)
`body` = `core.metrics.MetricsSnapshot.to_dict()`:
```json
{"attack_id": "...", "method": "GET", "target": "...", "started_ts": 0.0,
 "sent": 0, "ok": 0, "error": 0, "timeout": 0, "shed": 0,
 "bytes_in": 0, "bytes_out": 0, "inflight": 0, "queue_depth": 0,
 "rate_rps": 0.0, "concurrency": 0,
 "latency": {"count":0,"mean":0,"p50":0,"p95":0,"p99":0,"max":0}}
```
The METRICS body may carry fleet extras alongside the snapshot fields:
`client_id` (routing) and `load` (the same 0..1 ratio as PONG — metrics
are the *in-attack* telemetry carrier).

Controller keeps the latest snapshot per `attack_id`, serves it to the dashboard
(SSE), the Prometheus endpoint, and 1-minute SQLite rollups.

### MESH — node ↔ node (gossip every ~10 s)
```json
{"node_id": "node-1", "addr": "127.0.0.1:547",
 "peers": ["127.0.0.1:548", "127.0.0.1:549"],
 "clients": [{"client_id": "client-a", "node_id": "node-2"}],
 "load": 0.4, "ts": 0.0}
```
Peers merge peer-sets and `client_id → node_id` maps (flood-with-dedup). Gives
topology, relay routing, and failover knowledge (which node a client moved to).
The sender's `addr` is its dialable address: inbound connections arrive on an
ephemeral port, so the receiver canonicalises the peer's addr to it.

### REDIRECT — node → client (self-healing)
```json
{"nodes": ["127.0.0.1:548", "127.0.0.1:549"], "reason": "failover"}
```
Client picks a reachable node and reconnects. Sent when the serving node dies or
wants to rebalance.

### PING / PONG / ERROR / GOODBYE
- PING/PONG: `body = {}` (keepalive; a missed pong ⇒ peer suspect). A
  client's PONG additionally carries `{"client_id": …, "load": …}` —
  `load` is loadavg/cores; the node clamps it to 0..1 into the client's
  ROSTER entry (what the dashboard's load gauges render). It is the
  client's *idle* telemetry carrier (PONGs flow every keepalive interval
  even with no attack running).
- ERROR: `{"message": "...", "code": "..."}`.
- GOODBYE: `{"reason": "shutdown" | "detach" | "destroy"}` — the client's
  close reasons: `shutdown` (request_stop / `stop <client>`), `detach` (goes
  standalone), `destroy` (disconnects and deletes itself).

---

## 5. Behavioural requirements

### node (`node/`)
- TCP server (host/port from `node.toml`; default `0.0.0.0:547`). Accepts
  **controller**, **client**, and **node** (mesh) roles on the same listener — dispatch
  by the hello `role`.
- Serves clients: on ROSTER-worthy change, push ROSTER to every connected controller.
- **Relay:** a COMMAND whose `target_client` is not local is forwarded over a
  mesh peer connection; the RESPONSE/METRICS travels back the same way.
- **Mesh gossip** (`node/mesh.py`): configured `mesh_peers` + learned peers;
  periodic MESH exchange; maintain `client_id → node_id`.
- **Self-healing:** detect dead controller/client/peer (EOF or ping timeout); when a
  serving node is gone, clients get REDIRECT to a peer. Reconnect to peers with
  backoff + jitter.
- Persist nothing required; roster is in memory (controller is the source of truth).

### client (`client/`)
- Connect to a node — an **ordered candidate list** with failover:
  `[node] hosts = ["host:port", …]` (multi) or `[node] host/port` (single,
  the classic form) from `client.toml`; a packaged build bakes the
  controller's configured nodes in (the generated `client/_build_defaults.py`
  — gitignored, regenerated every build); else `127.0.0.1:547`. `--node
  HOST:PORT` leads the list (the other candidates stay behind it as
  failover). A failed connect tries the next candidate, cycling; a plain
  disconnect retries the last connected candidate first. **Self-healing
  reconnect** with exponential backoff + jitter; honour REDIRECT (takes
  precedence over the candidate list).
- **Flood engine** (`client/engine/`) — the centrepiece, built from scratch:
  - `scheduler.py`: bounded **worker pool**; **token-bucket rate limiter** per
    target (`rate` req/s, 0 = unlimited); **AIMD adaptive concurrency** (grow
    in-flight on success/low latency, halve on timeout/error/latency spike);
    **backpressure** (bounded queue; `on_full = shed | block`, count `shed`).
    Burst dispatch: the datagram family (`UDP`, `DNS`) is persistent and sends
    `burst` datagrams (option, default 16) per event-loop yield, recording one
    metrics unit per burst — `record(..., units=K)` scales sent/ok/error and
    the latency histogram by K. Churn methods honour `hold_ms` (option) so a
    client can hold sockets past the SYN-retransmit wave.
  - `methods.py`: attack surfaces as a **plugin registry**
    (`@method("GET")`, `register_method`, `list_methods`). Built-ins:
    HTTP/1.1 `GET/POST/PUT/DELETE/HEAD` (aiohttp, keep-alive pool, custom
    headers/body/query, cache-bust, range), `H2` (h2, multiplexed — *not* a
    fresh TLS+h2 per request), `WS` (websocket), `SLOWLORIS`,
    TCP `SYN/ACK/FIN/RST/CONNECT` churn, `UDP`, `ICMP`, `DNS` (scapy, spoofed
    src), and **custom packet crafting** via scapy (flag combos, payloads,
    random/spoofed source subnets).
  - `metrics.py`: per-attack collector feeding `MetricsSnapshot`
    (counters, gauges, `LatencyHistogram`). Push METRICS every ~2 s + final.
  - `plugins/`: drop-in attack plugins. The loader scans the dir at boot.
- Engine must expose: start(attack_spec) → runs → metrics; stop(attack_id);
  list active. Multiple concurrent attacks per client allowed.
- **Hidden footprint (packaged runs)**: the resolved data dir is the user
  data dir (`$XDG_DATA_HOME/<name>` / `%LOCALAPPDATA%\HostWorker`), falling
  back to a hidden `<exe dir>/.<name>` when read-only; persistent data
  (identity, trust, config) + the background log are encrypted per file /
  per record (ChaCha20-Poly1305 under a hidden 0600 keyfile —
  `client/vault.py`). Source trees keep plaintext `client/data`.
- **Appliance default (packaged runs)**: a bare run of the built client
  detaches hidden — a *quiet* spawn, no visible output, the banner and
  logs land in the encrypted `client.log` — and (re)installs the
  start-at-login entry (idempotent, self-healing: a moved executable or
  a wiped entry is restored by the next run), on both Windows (Run key)
  and Linux (systemd-user / XDG). `--foreground` escapes to the
  attached visible run; explicit `--autostart` actions stay one-shot.
  The Linux unit is `Type=forking` + `PIDFile`, so
  `systemctl --user status/stop` tracks the real worker, not the
  exited spawner. A live child already satisfies "running": a bare run
  then no-ops (single instance — the pidfile is liveness-checked, so a
  killed child's stale file never blocks a respawn; under pidfile loss
  the guard falls back to the systemd service's MainPID, and a child
  removes the pidfile only when it names that child — a sibling's exit
  never eats a newer holder's file); the install
  short-circuits with zero systemctl calls when the entry is installed,
  enabled and current, and a wedged user bus degrades to the
  best-effort warning instead of stalling the run.
- **Build** (controller-side): `build [out-dir] [backend] [--name=X]
  [--node HOST:PORT]` / `--build-client [--client-name X] [--node
  HOST:PORT]` — default `build/hostworker`; every build bakes the
  controller's configured nodes (or the `--node` override) into the client
  as its default connection target — the generated, gitignored
  `client/_build_defaults.py`, shipped by all three backends; an empty
  list leaves `BUILD_NODES = []` — the client's own default
  (`127.0.0.1:547`) resolves the target. The zipapp fallback is an encrypted
  container (plaintext bootstrap + the encrypted zipapp payload embedded in
  it), runnable with plain `python hostworker` and zero extra files.

### controller (`controller/`)
- `controller.py`: connect to nodes (from `controller.toml` `nodes = [...]`), keep
  ROSTER, route COMMAND by `client_id → node_id`, collect RESPONSE/METRICS,
  track active attacks, **self-healing** node reconnects.
- `controller.toml` extras: `[api] token` — shared secret gating the
  dashboard (`X-Squall-Token` header or `?token=` query param; empty = open,
  the LAN-trust default); `[fleet] merge` — `worst` (default) or `mean`, how
  fan-out p95/p99/max fold into the fleet view.
- `shell.py` + `commands.py`: **prompt_toolkit** shell — dynamic completions
  (node/client ids, methods, campaign names, paths), history, styled prompt,
  live status. Commands: `connect`, `topology`, `clients`, `nodes`, `nodes
  mesh`, `attack start|stop|list|clear`, `campaign create|run|list|stop|
  delete|enable|disable|clear`, `bench`, `build [out-dir] [backend]
  [--name=X] [--node HOST:PORT]`, `metrics`, `stopall`, `stop`, `detach`,
  `destroy`, `status`, `trust`, `log`, `role`, `help`, `quit`. **Roles**
  (not root/non-root): `viewer` < `operator` < `admin` (gated per command;
  default role from `controller.toml`, override `--role`). `help` lists
  every command with its one-line description + minimum role; `help
  <command>` shows the full description — the listing derives from the
  handlers' docstrings (first line = short description, the rest = the
  detail). The shell's `build` and `connect` re-read `controller.toml`
  from disk on every invocation (the controller's own node links keep the
  startup config).
- `api.py`: **FastAPI + uvicorn** dashboard — `GET /` (serves `controller/web/`),
  `GET /events` (SSE: topology + metrics deltas + log lines),
  `GET /api/topology|clients|nodes|methods|attacks|campaigns|runs|logs|rollups`,
  `POST /api/attacks/start|stop|stop-all|clear`, `POST /api/runs/clear`
  (optional `{"campaign": name}` scopes it), `POST /api/campaigns` (create)
  plus `/api/campaigns/run|stop|toggle|delete`, `POST /api/logs/clear`,
  `GET /api/metrics`, `GET /metrics` (Prometheus text). Frontend = vanilla JS
  + Canvas/SVG (no CDN, no build): a hash-routed
  console with six pages — `#/overview` (KPI strip + state/command/telemetry
  wall), `#/fleet` (topology + node cards + client load bars), `#/attacks`
  (launch form + full ledger + per-client detail pane), `#/campaigns` (create
  form + campaign run/stop + run ledger), `#/metrics` (four live charts +
  1-minute rollups), `#/logs` (filterable journal).
- `campaigns.py` + `store.py`: **SQLite** (`controller/data/squall.db`) — campaigns
  (named attack plans + schedule: once/interval/cron-lite) and `attack_runs` +
  1-minute `metrics_rollups`. A scheduler thread fires due campaigns.
- Guard the `fastapi`/`prompt_toolkit` imports so `controller/main.py` can run
  shell-only or api-only (`--shell` / `--api` / `--both`, default `--both`).

---

## 6. Conventions

- Python ≥ 3.11. stdlib first: `asyncio`, `sqlite3`, `tomllib`, `json`,
  `statistics`, `time`, `random`, `socket`, `struct`, `dataclasses`, `enum`,
  `pathlib`, `argparse`, `logging`, `threading`. Third-party only as in
  `requirements.txt`.
- Logging via `core.log.get_logger(name)` (one shared format).
- Config via `core.config.load_config(path, defaults)` (auto-creates).
- Trust via `core.config.TrustStore`.
- Every frame is an envelope; always set `id` on COMMAND/RESPONSE pairs.
- Graceful shutdown: SIGINT/SIGTERM → GOODBYE + close sockets + join threads.
- No blocking `input()` in library code (the shell owns stdin).
- Keep components independently runnable; `controller` must not import `node`/`client`
  and vice versa (only `core` is shared).
