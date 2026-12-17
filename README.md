# Squall

A sudden storm on the horizon: a ground-up DDoS botnet in the hub-and-spoke
shape, rebuilt around three storm-fleet components — a **controller** that
commands, **nodes** that relay and form a mesh, and **clients** that do the
work — sharing one small `core/` package, with
modern crypto, a rebuilt adaptive flood engine, an operator shell, and a live
web dashboard.

```
  ┌──────────────┐                       ┌──────────────┐              ┌──────────────┐
  │  controller  │────── commands ──────►│     node     │◄────────────►│     node     │  …
  │  shell + ui  │◄─── roster / metrics ─│  mesh relay  │  mesh gossip │  mesh relay  │
  └──────────────┘                       └──────────────┘              └──────────────┘
                                 serves clients │
                                                ▼
                                         ┌──────────────┐  ┌──────────────┐
                                         │    client    │  │    client    │  …
                                         │ flood engine │  │ flood engine │
                                         └──────────────┘  └──────────────┘
```

> **Status:** every component is independently runnable. See
> [Running](#running) and [CONTRACT.md](CONTRACT.md) for the full contract.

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

The hub-and-spoke shape works, but a teaching-shaped build of it ships
RSA-2048 + AES-GCM auth, a per-request flood loop with no rate limiting or
adaptivity, a readline shell gated by OS username, and near-identical `core/`
packages copy-pasted into every component. Squall keeps the topology and the
ideas, and rebuilt the rest to win on three axes:

| Axis | Baseline shape | **Squall** |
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
bootstraps `sys.path` to the `squall/` root itself):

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
python node/main.py --port 548 --peers 127.0.0.1:547 --name node-2
python client/main.py --node 127.0.0.1:548
```

(Distinct `--name`s keep gossip unambiguous; two nodes sharing the default
name still route — clients tagged with the shared name are attributed to
the peer that serves them — but the mesh logs a warning about it.)

Run subsets: `python controller/main.py --shell` / `--api`.

First run auto-creates `<component>/data/` (identity keys, a TOML config with
sane defaults, and a TOFU trust store). **No manual setup.**

### Packaging the client

The controller owns the build: it packages the flood client into a standalone
executable so bots never need a Python environment of their own.

```bash
python controller/main.py --build-client [--out build] [--client-name X] [--backend auto|pyinstaller|nuitka|zipapp] [--node HOST:PORT]
build build nuitka --name=mybot   # the same build from the operator shell
build build --node=10.0.0.5:547   # bake one node (repeatable; default: the controller.toml nodes)
```

Default artifact name **hostworker** (svchost-style innocuous disguise),
default output **build/** at the repo root; `--client-name` / `--name=X`
override both the file name and the runtime naming (data dir, autostart
entries — see *Hidden footprint* below). The packager is your choice:
`--backend pyinstaller|nuitka|zipapp`, with `auto` (default) picking
PyInstaller → Nuitka → zipapp, first one installed. PyInstaller is the fast
route (~20s); Nuitka compiles to C and yields a smaller binary (~6min
without ccache, and onefile on Linux needs `patchelf`). With neither
installed the build falls back to a stdlib zipapp — an **encrypted
container**: a plaintext bootstrap with the ChaCha20-Poly1305-encrypted
zipapp payload embedded in it, which runs with plain `python hostworker`
and zero extra files. The exes stay plaintext binaries (the OS must exec
them directly) and get the hidden attribute on Windows; a future
launcher-stub option could wrap them in the same container form — not
built. The build is watchable: `[build]` phase lines plus the packager's
own progress stream to stdout, ending in a summary (elapsed time + artifact
size).

Every build also bakes **the controller's nodes** into the client as its
default connection target: the configured node addresses (`controller.toml`
`nodes` / `[nodes] hosts` — the same list the controller self-heals from)
are written into the generated `client/_build_defaults.py`, which all three
backends ship (the zipapp stage copies it with the `client/` tree;
pyinstaller/nuitka trace the import from `client/main.py`). The packaged
client therefore joins the fleet's nodes out of the box — no `--node`, no
config — trying them in order and failing over to the next candidate on a
connect error. An empty node list bakes `BUILD_NODES = []` — the client
resolves `client.toml` / its own default (`127.0.0.1:547`) — and the
build says so; `--node HOST:PORT` overrides the baked list for one build.
The shell's `build` (like `connect`) re-reads `controller.toml` from
disk — edit it while the controller runs and the next build bakes the new
nodes (the controller's own startup node links keep the startup config —
no restart semantics). A `client.toml` `[node] hosts = [...]` (multi) or
`[node] host/port` (single) and a `--node` on the client command line
always win over the baked-in defaults. Source-tree runs pick the nodes up
too once a build happened in the checkout — the generated file is
gitignored; delete it to reset to the plain default.

### Running the client in the background

Bots are usually headless: the client can hide from the terminal and start
with the machine, on both Windows and Linux.

```bash
python client/main.py --background         # detach: keeps running, no terminal
python client/main.py --autostart install  # start it at every login/boot
python client/main.py --autostart status   # report the mechanism + state
python client/main.py --autostart uninstall
```

`--background` (alias `--daemon`) detaches the process: on POSIX a double
fork + `setsid` (orphaned to init, no controlling terminal) with all output
redirected to the data dir's `client.log` — **encrypted per record** —
rotated at ~1 MiB, one `.1` kept — and the PID written to `client.pid`
(removed on exit); on
Windows the client re-execs itself hidden (`CREATE_NO_WINDOW |
DETACHED_PROCESS`) with the same log/PID handling. The banner and the
methods list go to the log, not the terminal; the parent exits once the
child is up.

`--autostart install` registers start-at-login per OS, named after the
client (`hostworker.*` / `HostWorker` for the default name; `squall-client.*`
/ `SquallClient` from a source tree): Windows writes the HKCU
`...\CurrentVersion\Run` key (`HostWorker` = the executable); Linux writes a
**systemd user** unit (`~/.config/systemd/user/hostworker.service`,
`Restart=on-failure`, enabled `--now`) when systemd is present — with a
`loginctl enable-linger` hint so it survives logout — else an XDG
`~/.config/autostart/hostworker.desktop` entry. Both point at the packaged
executable when the client is packaged, at `python client/main.py`
otherwise. `uninstall` reverses; `status` reports which mechanism is in
place and its state.

A **built** client does this by default: a bare run of the artifact —
double-clicked, from a shell, or launched by the startup entry —
detaches into the hidden background with **no visible output** (the
banner and the logs land in the encrypted `client.log`) and
(re)installs the start-at-login entry (idempotent, self-healing: a moved
executable or a wiped entry is restored by the next run; a second bare
run while a child is already running no-ops — single instance, the
pidfile is liveness-checked), on both Windows (Run key) and Linux
(systemd-user unit / XDG autostart).
`--foreground` is the escape hatch (attached, visible output); explicit
`--autostart` actions stay one-shot. The Linux unit is `Type=forking`
with a `PIDFile`, so `systemctl --user status/stop` tracks the real
worker rather than the exited spawner.

The controller drives each client's lifecycle from the shell (and the
dashboard's REST API, `POST /api/clients/{id}/stop|detach|destroy`):

- `stop <client>` — graceful shutdown: the client says GOODBYE and exits;
  it leaves the fleet until the next startup/autostart.
- `detach <client>` — the client goes fully standalone: it drops the
  node/controller connection and **keeps running** on its own; its last
  attack continues to completion and nothing is tracked. It ends only with
  the machine (kill or reboot — reboot + autostart re-registers it).
- `destroy <client>` — disconnect and delete: ack, GOODBYE, then remove
  the start-at-login entry (unregistered without a stop job — the client
  IS the service and is about to exit), wipe the data footprint (identity
  keys, trust, config, log, PID file, `vault.key`) and, for packaged
  builds, the artifact itself (plus any container sidecar). The next run
  regenerates a fresh identity — and, for built clients, re-installs the
  startup entry (the appliance self-heals) — no traces left behind.

Less-trace defaults throughout: background mode, capped log, PID file and
the autostart entry all live under the client's own data dir — and `destroy`
leaves none of it.

### Hidden footprint

A packaged client tries to leave as few readable traces as possible:

- **Name**: the artifact defaults to `hostworker` (svchost-style disguise;
  `--client-name` / `build … --name=X` override). The name drives the data
  dir and the autostart entries (`hostworker.service`, `hostworker.desktop`,
  Run value `HostWorker`).
- **Data location**: the user data dir — `$XDG_DATA_HOME/hostworker` else
  `~/.local/share/hostworker/` (Linux), `%LOCALAPPDATA%\HostWorker\`
  (Windows) — when it is writable. Read-only or portable installs (Program
  Files, a USB stick) fall back to a hidden dir beside the executable
  (`<exe dir>/.hostworker/` — dot-name on Unix, hidden attribute on
  Windows): per-machine state instead of per-install state.
- **Encryption**: identity keys, `trust.json`, `client.toml` and the
  background log are encrypted per file with ChaCha20-Poly1305 under an
  auto-generated 32-byte key in a hidden 0600 keyfile (`vault.key`) inside
  the data area — zero config, headless-safe. The log is encrypted per
  record, so append-only rotation keeps working. What this does *not*
  protect: the keyfile itself (its protection is location + permissions,
  not content), the exes' binaries (plaintext by necessity), and the
  zipapp container's embedded build key (the payload is a container form,
  not a secret — anyone with the file can unpack it). Tamper detection
  comes free from the AEAD tag: corrupt records surface as markers/errors
  instead of crashing the client.
- **Migration**: a pre-change build's plaintext `<exe dir>/data` is copied
  and encrypted over on the first packaged run (best-effort, one-shot).
- **Autostart naming + destroy**: entries use the resolved client name;
  `destroy <client>` unregisters the entry, wipes the resolved data dir —
  including `vault.key` — plus the artifact itself.
- **Source-tree exception**: `client/data` stays visible and plaintext in a
  checkout — dev transparency; hiding + encryption apply to packaged runs.

---

## Architecture

Three components + one shared package:

```
squall/
  core/        the contract: crypto, framing, protocol, metrics, config, logging
  controller/  shell, FastAPI dashboard, campaigns, metrics aggregation
  node/        TCP server, client serving, mesh gossip, relay, redirect
  client/      flood engine (scheduler + methods + plugins), metrics
```

`core/` is the **only** shared module. The components never import each other —
they agree only through the `core/` protocol, so each stays independently
runnable. (The alternative is a triplicated `core/` in every
component, kept in sync by hand.)

### The protocol (`core/`)

Every connection is the same four-step ritual, implemented once in
`core/protocol.py::handshake`:

1. **Hello** (plaintext): each side sends `{proto, role, id_pub (Ed25519),
   x_pub (X25519), ts}`.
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
correlates a `COMMAND` with its `RESPONSE` (replacing the
drain-stale-responses desync hack). The full body schema for every message type
lives in [CONTRACT.md](CONTRACT.md) §4.

### The mesh (`node/`)

Nodes gossip with each other (`MESH` every ~10 s): peer sets and a
`client_id → node_id` map, merged with dedup. This gives the fleet three things
a static hub-and-spoke does not:

- **Topology awareness** — the controller draws the real graph (nodes, their clients,
  mesh edges).
- **Relay routing** — a command for a client on *another* node is forwarded over
  the mesh peer that serves it; the response travels back the same way.
- **Failover + migration** — when a serving node dies, its clients get a
  `REDIRECT` to a surviving peer and reconnect (self-healing, backoff + jitter).

### The flood engine (`client/engine/`) — the centrepiece

The classic floods are `while not expired: await one_request()` loops: no rate
limit, no adaptivity, no backpressure, no metrics, and an H2 flood that
re-establishes TLS + the h2 preface *per request*. Squall's engine replaces
that with a real scheduler:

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
to add a surface (the loader scans the dir at boot).

### Security model

- **Ed25519** identities (fast, small) auto-generated per component — no manual
  key copying (no `cp controller/.../pub.key node/.../` step).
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
- **Roles** — `viewer` < `operator` < `admin` gate commands (OS-username
  gating — root = full, others = limited — is the alternative).
- **FastAPI dashboard** — a live topology graph, attack start/stop controls,
  real-time charts (req/s, bytes/s, p50/p95/p99 latency) fed by Server-Sent
  Events,
  client/node tables, and a log tail. Vanilla JS + Canvas/SVG — **no CDN, no
  build step**. Plus a **Prometheus** `/metrics` endpoint.
- **Campaigns** — named attack plans with a schedule (once / interval), stored
  in SQLite (`controller/data/squall.db`) alongside `attack_runs` and 1-minute
  metrics rollups, fired by a scheduler thread.

---

## Design wins, in one place

**Attacks**
- Rate-limited (token bucket), adaptive (AIMD), backpressured (bounded queue +
  shed), and *measured* (per-attack metrics + latency percentiles) — the
  baseline had none of these.
- Multiplexed H2 instead of a fresh TLS+h2 per request.
- Raw-packet surfaces (SYN/ICMP/DNS, spoofed sources) via scapy, plus a plugin
  registry so new surfaces are a file drop.

**Security**
- Ed25519 + X25519 + ChaCha20-Poly1305 + HKDF instead of RSA-2048 + AES-GCM.
- Mutual auth, replay protection, and forward-secret counter-based rekey.
- TOFU trust + auto-generated keys + sane TOML defaults — zero manual setup.

**Shell & UI**
- A real shell (completions, history, roles) and a live web dashboard with
  charts + attack controls + Prometheus — the baseline had a readline shell
  and no UI.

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
WS floods), `h2` (HTTP/2), `scapy` (raw packet crafting),
`fastapi` + `uvicorn` (dashboard), `prompt_toolkit` (shell). Everything else is
stdlib (`asyncio`, `sqlite3`, `tomllib`, `json`, `statistics`, `threading`, …).
Python ≥ 3.11. `pyinstaller` and `nuitka` are optional — only the
controller's client build uses them, and a zipapp covers their absence.

## Layout

```
squall/
  core/            the shared contract: crypto, frame, protocol, metrics, config, log
  controller/      main, controller, shell, commands, api, campaigns, store, build, web/
  node/            main, server, mesh
  client/          main, worker, engine/, plugins/
  CONTRACT.md      integration contract — message bodies + conventions
  README.md        this file
  requirements.txt
```

License: GPL v3.
