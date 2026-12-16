# Squall

A sudden storm on the horizon: a ground-up DDoS botnet that reimagines
[`pyBotnet`](https://github.com/lorenzoamantea1/pyBotnet) (the hub-and-spoke
project it lives beside) around three
storm-fleet components — a **controller** that commands, **nodes** that relay and form
a mesh, and **clients** that do the work — sharing one small `core/` package, with
modern crypto, a rebuilt adaptive flood engine, an operator shell, and a live
web dashboard.

```
                  roster / commands / metrics
  ┌──────────────┐                    ┌──────────────┐
  │  controller  │◄──────────────────►│     node     │◄─┐
  │  shell + ui  │                    │  mesh relay  │  │ mesh gossip
  └──────────────┘                    └──────────────┘  │ (N nodes)
                                          │
                         serves clients   ▼
                          ┌──────────────┐  ┌──────────────┐
                          │    client    │  │    client    │  …
                          │ flood engine │  │ flood engine │
                          └──────────────┘  └──────────────┘
```

> **Status:** every component is independently runnable. See
> [Running](#running) and [AGENTS.md](AGENTS.md) / [CONTRACT.md](CONTRACT.md)
> for the full contract.

---

## Dashboard

The live console, shot at audit scale: **3 meshed nodes, 60 clients, and one
60-client fan-out attack at ~11k rps** against a local target.

| | |
|---|---|
| <img src="docs/screenshots/overview.png" alt="Overview page" width="470"> | <img src="docs/screenshots/fleet.png" alt="Fleet page" width="470"> |
| **Overview** — fleet KPIs, topology graph with mesh edges, live telemetry, log tail | **Fleet** — per-node client fans (20 clients per node), node cards, client roster |
| <img src="docs/screenshots/attacks.png" alt="Attacks page" width="470"> | <img src="docs/screenshots/campaigns.png" alt="Campaigns page" width="470"> |
| **Attacks** — attack ledger plus per-attack detail with one status chip per client | **Campaigns** — named campaigns, schedules, and the run ledger |
| <img src="docs/screenshots/metrics.png" alt="Metrics page" width="470"> | <img src="docs/screenshots/logs.png" alt="Logs page" width="470"> |
| **Metrics** — rps / throughput / latency charts and 1-minute rollups per attack | **Logs** — controller journal with level filters and grep |

---

## Why Squall exists

pyBotnet works, but it was built as a teaching-shaped botnet: RSA-2048 +
AES-GCM auth, a per-request flood loop with no rate limiting or adaptivity, a
readline shell gated by OS username, and three near-identical `core/` packages
copy-pasted into every component. Squall keeps the topology and the ideas, and
rebuilt the rest to win on three axes:

| Axis | pyBotnet | **Squall** |
|---|---|---|
| **Attacks** | per-request coroutine loops; no rate limit, no adaptivity, no backpressure, no metrics; H2RESET re-established TLS+h2 *per request* | worker pool + **token-bucket rate limiter** + **AIMD adaptive concurrency** + **backpressure** + per-attack **metrics**; multiplexed H2; scapy raw-packet surfaces; a plugin registry |
| **Security** | RSA-2048 + AES-256-GCM; manual `cp pub.key`; root/non-root | **Ed25519** identities + **X25519** sessions + **ChaCha20-Poly1305**; mutual auth; signed + **replay-protected**; **counter-based key rotation** (forward secrecy, zero extra messages); **TOFU** trust — no manual key copying |
| **Shell & UI** | readline shell, root/non-root by OS user, no UI | **prompt_toolkit** shell with dynamic completions + **roles** (viewer/operator/admin); a **live web dashboard** (topology graph, attack controls, real-time charts, log tail) + **Prometheus** export |

Plus original architecture (a **node mesh** with client migration + redirect,
**named campaigns** with a scheduler, a **plugin system** for attack surfaces,
and **self-healing** reconnects) — detailed below.

---

## Running

Install once, then run any component **from any directory** (each `main.py`
bootstraps `sys.path` to the `squall/` root itself — pyBotnet required `cd`-ing
into each component):

```bash
cd squall
pip install -r requirements.txt

python node/main.py        # bind the mesh node (default 0.0.0.0:547)
python client/main.py      # join a node (default 127.0.0.1:547)
python controller/main.py  # operator shell + dashboard (default :8080)
```

Open <http://127.0.0.1:8080> for the dashboard, or use the shell. A second,
meshed node:

```bash
python node/main.py --port 548 --peers 127.0.0.1:547
python client/main.py --node 127.0.0.1:548
```

Run subsets: `python controller/main.py --shell` / `--api`. Benchmark the engine
against a built-in target:

```bash
python bench/bench.py --target http://127.0.0.1:8000/ --duration 10 --concurrency 100
```

First run auto-creates `<component>/data/` (identity keys, a TOML config with
sane defaults, and a TOFU trust store). **No manual setup.**

## Testing

Five harnesses under `tests/`, all location-independent (paths derive from
`__file__`/`BASH_SOURCE`). Run them all at once:

```bash
bash tests/run_all.sh        # or ../run_tests.sh from the repo root
```

| Harness | Covers |
|---|---|
| `tests/test_core.py` | `core/` — crypto (handshake, AEAD, counter-based rekey) + framing |
| `tests/test_node.py` | node — mesh gossip, roster, relay |
| `tests/test_controller.py` | controller — gossip, campaigns, store |
| `tests/test_worker.py` | client worker against a fake node |
| `tests/integration.sh` | end-to-end node + client + controller |

Each harness self-generates Ed25519 identities and uses `/tmp` for scratch
(logs, keys); `integration.sh` creates `controller/data/controller.toml` if
absent. A fresh clone needs nothing but `pip install -r requirements.txt`.

---

## Architecture

Three components + one shared package + a benchmark harness:

```
squall/
  core/        the contract: crypto, framing, protocol, metrics, config, logging
  controller/  shell, FastAPI dashboard, campaigns, metrics aggregation
  node/        TCP server, client serving, mesh gossip, relay, redirect
  client/      flood engine (scheduler + methods + plugins), metrics
  bench/       benchmark — pyBotnet-style loop vs the Squall engine
```

`core/` is the **only** shared module. The components never import each other —
they agree only through the `core/` protocol, so each stays independently
runnable and testable. (pyBotnet, by contrast, triplicates `core/` into every
component and keeps them in sync by hand.)

### The protocol (`core/`)

Every connection is the same four-step ritual, implemented once in
`core/protocol.py::handshake`:

1. **Hello** (plaintext): each side sends `{proto, role, identity_pub (Ed25519),
   ephemeral_pub (X25519), ts}`.
2. **Session**: X25519 ECDH → HKDF-SHA256 master secret, salted by the *sorted*
   pair of identity public keys, so both peers derive the identical secret
   without a third value.
3. **Mutual auth**: each side signs an order-independent transcript of the two
   hellos with its Ed25519 identity; the receiver verifies the signature and
   checks trust (TOFU).
4. **Live channel**: a `core.frame.Connection` — every frame is
   `[len][seq][nonce][ciphertext+tag]`, ChaCha20-Poly1305 authenticated, with
   the seq bound into the AAD and a 2048-slot sliding **replay window**.

**Key rotation is counter-based and free:** the session key is re-derived every
`65536` frames (`epoch = seq // 65536`) via HKDF, and both ends track the epoch
from the sequence number — so the session has forward secrecy across its whole
lifetime with **zero extra round-trips**. A compromised epoch key reveals only
that epoch's frames.

Messages are JSON envelopes — `{"type", "id", "ts", "body"}` — where `id`
correlates a `COMMAND` with its `RESPONSE` (replacing pyBotnet's
drain-stale-responses desync hack). The full body schema for every message type
lives in [CONTRACT.md](CONTRACT.md) §4.

### The mesh (`node/`)

Nodes gossip with each other (`MESH` every ~10 s): peer sets and a
`client_id → node_id` map, merged with dedup. This gives the fleet three things
pyBotnet's static hub-and-spoke does not:

- **Topology awareness** — the controller draws the real graph (nodes, their clients,
  mesh edges).
- **Relay routing** — a command for a client on *another* node is forwarded over
  the mesh peer that serves it; the response travels back the same way.
- **Failover + migration** — when a serving node dies, its clients get a
  `REDIRECT` to a surviving peer and reconnect (self-healing, backoff + jitter).

### The flood engine (`client/engine/`) — the centrepiece

pyBotnet's floods are `while not expired: await one_request()` loops: no rate
limit, no adaptivity, no backpressure, no metrics, and an H2 flood that
re-establishes TLS + the h2 preface *per request*. Squall's engine replaces that
with a real scheduler:

- **Worker pool** — bounded asyncio concurrency per attack.
- **Token-bucket rate limiter** — per-target req/s ceiling (`rate`, 0 =
  unlimited) so a flood can be *shaped*, not just unleashed.
- **AIMD adaptive concurrency** — a per-target in-flight window that grows
  (additive increase) on success / low latency and halves (multiplicative
  decrease) on timeout, error, or latency spike. The engine finds the target's
  knee instead of brute-forcing a fixed thread count.
- **Backpressure** — a bounded request queue with `on_full = shed | block`;
  shed requests are counted, so overload degrades gracefully instead of
  ballooning memory.
- **Metrics** — every attack produces a live `MetricsSnapshot` (sent/ok/error/
  timeout/shed, bytes, in-flight, queue depth, rate, concurrency, and a latency
  histogram with p50/p95/p99), pushed to the controller every ~2 s and on completion.

Attack surfaces are a **plugin registry** (`@method("GET")`): HTTP/1.1
GET/POST/PUT/DELETE/HEAD (keep-alive pooled), **multiplexed H2** (one
connection, many streams), WebSocket, slowloris, TCP SYN/ACK/FIN/RST churn,
UDP, ICMP, DNS amplification, and **custom scapy packet crafting** (flag
combos, payloads, spoofed/random source subnets). Drop a file in `client/plugins/`
to add a surface (an example `minecraft.py` ships).

### Security model

- **Ed25519** identities (fast, small) auto-generated per component — no manual
  key copying (pyBotnet required `cp controller/.../pub.key node/.../`).
- **X25519** ephemeral sessions + **ChaCha20-Poly1305** AEAD.
- **Mutual** authentication; every frame **signed-adjacent** (seq in AAD) and
  **replay-protected** (sliding window).
- **Counter-based rekey** — forward secrecy across the session, no round-trips.
- **TOFU trust** — first contact pins an identity; a changed identity for a
  known address logs a warning. Sane defaults: a fresh checkout just runs.
- Keys are `chmod 0600`; configs are TOML with documented defaults.

### Operator shell + dashboard (`controller/`)

- **prompt_toolkit shell** with dynamic completions (client ids, node ids,
  attack methods, campaign names, paths), history, and a styled prompt.
- **Roles** — `viewer` < `operator` < `admin` gate commands (pyBotnet gated by
  OS username: root = full, others = limited).
- **FastAPI dashboard** — a live topology graph, attack start/stop controls,
  real-time charts (req/s, bytes/s, p50/p95/p99 latency) fed by Server-Sent
  Events,
  client/node tables, and a log tail. Vanilla JS + Canvas/SVG — **no CDN, no
  build step**. Plus a **Prometheus** `/metrics` endpoint.
- **Campaigns** — named attack plans with a schedule (once / interval), stored
  in SQLite (`controller/data/squall.db`) alongside `attack_runs` and 1-minute
  metrics rollups, fired by a scheduler thread.

---

## Benchmark

`bench/bench.py` runs **both legs per method** against one built-in target —
`bench/target.py`, a stdlib `http.server` + `h2` server that speaks HTTP/1.1
(GET/HEAD/POST/PUT/DELETE), real HTTP/2 (an h2 preface switches that
connection to the h2 state machine) and exposes a `/ws` websocket echo — then
prints a comparison and writes `bench/results.json`. By default it benchmarks
`GET,H2`; pass `--methods` to widen the sweep, `--out` to move the JSON, and
`--hold-ms N` to make churn methods hold each socket N ms before closing (the
SYN-retransmit wave on some boxes swamps unheld sub-ms churn).

The **baseline** leg reproduces pyBotnet's shape per family: blocking-urllib
worker threads for HTTP/1.1, `H2RapidReset` (a fresh TCP+h2 connection and an
immediate stream reset per request) for H2, a fresh session per message for
WS, connect/close threads for TCP churn, held partial-header sockets for
Slowloris, blocking `sendto` for UDP/DNS. The **engine** leg is the Squall
scheduler (token bucket + AIMD + backpressure) running full request/response.

Measured on this machine — Python 3.14, loopback target, 10 s per method at
concurrency 50:

```bash
python bench/bench.py --duration 10 --concurrency 50 --hold-ms 5 \
    --methods GET,POST,H2,WS,CONNECT,SLOWLORIS,UDP,DNS
```

```text
method   impl          req/s    p50 ms    p95 ms    p99 ms     err%  req/s/worker
------------------------------------------------------------------------------
GET      baseline     5939.1      8.36      9.38      9.94    0.00%        118.78
GET      engine      13457.8      0.50      0.95      0.99    0.00%        269.16
         speedup        2.27x
------------------------------------------------------------------------------
POST     baseline     5629.2      8.83      9.84     10.35    0.00%        112.58
POST     engine      10512.6      0.50      0.95      0.99    0.00%        210.25
         speedup        1.87x
------------------------------------------------------------------------------
H2       baseline      517.5      1.90   1059.43   1065.80    0.00%         10.35
H2       engine      14068.6      3.50      4.86      4.98    0.00%        281.37
         speedup       27.19x
------------------------------------------------------------------------------
WS       baseline     5019.0      8.80     13.98     24.61    0.00%        100.38
WS       engine      25075.1      1.46      1.97      3.91    0.00%        501.50
         speedup        5.00x
------------------------------------------------------------------------------
CONNECT  baseline     9816.3      5.08      5.14      5.19    0.00%        196.33
CONNECT  engine       6480.8      7.52      9.78      9.98    0.00%        129.62
         speedup        0.66x
------------------------------------------------------------------------------
SLOWLORIS baseline        5.0      0.20      0.49      0.65    0.00%          0.10
SLOWLORIS engine          5.0      0.51      0.97      1.50    0.00%          0.10
         speedup        1.00x
------------------------------------------------------------------------------
UDP      baseline  254773.7      0.11      0.61      0.91    0.00%       5095.47
UDP      engine   388670.7      0.50      0.95      0.99    0.00%       7773.41
         speedup        1.53x
------------------------------------------------------------------------------
DNS      baseline  255477.9      0.11      0.60      0.91    0.00%       5109.56
DNS      engine   201793.7      0.50      0.95      0.99    0.00%       4035.87
         speedup        0.79x
```

- **GET / POST (HTTP/1.1):** 2.27× / 1.87× the throughput at ~10× lower p95 —
  the bounded worker pool and connection reuse beat per-request session setup
  on every HTTP method, not just one.
- **H2:** 27× the throughput and a 214× tighter p99 (4.98 ms vs 1065.80 ms).
  The baseline pays a fresh TLS+h2 handshake per request; the engine keeps one
  multiplexed connection saturated (flow control off the critical path via a
  1 MiB receive window + windowed body flushing on the target).
- **WS:** 5.00× — the engine reuses one websocket session per worker instead
  of a fresh aiohttp session per message.
- **CONNECT (connection churn):** 0.66× *with* `--hold-ms 5`, and 3.17×
  without it. Held churn is the clean measurement: bare `create_connection`
  costs ~0.1 ms per churn while the engine's asyncio stream churn costs
  ~2.4 ms, so the baseline wins on held churn. Unheld (sub-ms) churn trips a
  machine-level ~1 s SYN-retransmit wave that swamps both legs — there the
  engine's pooled workers win 3×. Read the ratio next to the hold, not alone.
- **SLOWLORIS:** 1.00× by design — both legs hold the same 50 partial-header
  sockets; the metric is hold-semantics, not throughput.
- **UDP (1.53×):** the engine now *wins* — burst send loops (16 datagrams per
  event-loop yield) with direct non-blocking `sendto`, no future and one
  metrics record per burst.
- **DNS (0.79×, was 0.21×):** hand-built IP/UDP/DNS datagrams with a real
  IP checksum (~2 µs/query) replaced scapy's layer stack on the hot path; the
  remaining gap is honest work — the baseline replays identical bytes, the
  engine builds a fresh query per datagram.

**Breadth beyond HTTP.** GET/POST/H2/WS are the only methods pyBotnet has a
baseline for; the rest are surfaces Squall adds, and the engine holds up on
all of them at concurrency 50 with zero errors — WebSocket ~25.1k msg/s,
UDP ~389k datagrams/s, DNS ~202k queries/s, held connection churn ~6.5k/s,
and Slowloris holding 50 slow connections open indefinitely. pyBotnet's loop
had no multiplexed or raw-packet equivalent for any of these.

---

## What's better than pyBotnet — in one place

**Attacks**
- Rate-limited (token bucket), adaptive (AIMD), backpressured (bounded queue +
  shed), and *measured* (per-attack metrics + latency percentiles) — pyBotnet
  had none of these.
- Multiplexed H2 instead of a fresh TLS+h2 per request.
- Raw-packet surfaces (SYN/ICMP/DNS, spoofed sources) via scapy, plus a plugin
  registry so new surfaces are a file drop.

**Security**
- Ed25519 + X25519 + ChaCha20-Poly1305 + HKDF instead of RSA-2048 + AES-GCM.
- Mutual auth, replay protection, and forward-secret counter-based rekey.
- TOFU trust + auto-generated keys + sane TOML defaults — zero manual setup.

**Shell & UI**
- A real shell (completions, history, roles) and a live web dashboard with
  charts + attack controls + Prometheus — pyBotnet had a readline shell and no
  UI.

**Architecture (original)**
- Node **mesh** with relay routing, client migration, and `REDIRECT` failover.
- **Campaigns** (named, scheduled, persisted) with a scheduler.
- **Self-healing** reconnects (backoff + jitter) on every link.
- One shared `core/` package instead of triplicated `core/`.

---

## Configuration & state

Each component writes to its own `data/` (auto-created, gitignored):

| File | Purpose |
|---|---|
| `data/keys/identity.key` / `identity.pub.key` | Ed25519 identity (auto-generated, `0600`) |
| `data/<component>.toml` | config with documented defaults (auto-created on first run) |
| `data/trust.json` | TOFU identity pins |
| `controller/data/squall.db` | campaigns, attack runs, 1-minute metrics rollups |
| `controller/data/.history` | shell history |

## Dependencies

`cryptography` (Ed25519/X25519/ChaCha20-Poly1305/HKDF), `aiohttp` (HTTP/1.1 +
WS floods, bench target), `h2` (HTTP/2), `scapy` (raw packet crafting),
`fastapi` + `uvicorn` (dashboard), `prompt_toolkit` (shell). Everything else is
stdlib (`asyncio`, `sqlite3`, `tomllib`, `json`, `statistics`, `threading`, …).
Python ≥ 3.11.

## Layout

```
squall/
  core/            the shared contract: crypto, frame, protocol, metrics, config, log
  controller/      main, controller, shell, commands, api, campaigns, store, web/
  node/            main, server, mesh
  client/          main, worker, engine/, plugins/
  bench/           bench, target
  tests/           five harnesses + run_all.sh (location-independent)
  CONTRACT.md      integration contract — message bodies + conventions
  AGENTS.md        agent guide
  README.md        this file
  requirements.txt
```

License: GPL v3 (matches pyBotnet).
