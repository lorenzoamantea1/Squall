"""Client worker — the node connection + command loop.

Connects to a node — from the single ``node_host``/``node_port`` pair or
from an ordered **candidate list** (``nodes=``; what client/main.py passes
after merging config, build defaults and the CLI) — handshakes as role
``client`` (initiator), then pins its identity with a first frame
``COMMAND{kind: "register", client_id}`` (the node uses it for roster +
routing; every later METRICS/RESPONSE body carries ``client_id`` too —
belt-and-suspenders).

Command dispatch (correlated via the envelope ``id``):

* ``attack``  → ``engine.start(spec)``; stream METRICS every ~2 s while it
  runs; RESPONSE{status: ok|stopped, result: {...}} when it finishes.
* ``stop``    → ``engine.stop(attack_id)`` + RESPONSE{status: stopped}.
* ``exec``    → run a shell command + RESPONSE{result: {stdout, code}}.
* ``payload`` → ``sysinfo`` / ``sleep`` / ``echo`` + RESPONSE.
* ``ping``    → PONG.
* ``shutdown`` / ``detach`` / ``destroy`` → per-client lifecycle: graceful
  exit; standalone idle (no reconnect — in-flight attacks finish); or
  disconnect + remove the startup entry + wipe the data footprint (and the
  packaged executable). The GOODBYE reason matches; see
  :meth:`ClientWorker.run`.

Self-healing: exponential backoff + jitter on disconnect; a failed
connect **fails over to the next candidate** (cycling through the list —
the last connected candidate is retried first on a plain disconnect);
``REDIRECT`` reconnects to a listed node and takes precedence over the
candidate list; ``client_id`` is re-registered on every reconnect. The
node's blocking ``Connection.recv`` runs on a reader thread that feeds an
asyncio queue; sends happen on the event loop.
"""
from __future__ import annotations

import asyncio
import os
import pathlib
import random
import shutil
import socket
import threading
import time
import uuid
from typing import Optional

from core import (
    Connection,
    EphemeralKey,
    HandshakeError,
    IdentityKey,
    MsgType,
    TrustStore,
    body_of,
    envelope,
    get_logger,
    handshake,
    split_host_port,
    mtype,
)

from client.engine.scheduler import AttackSpec, Engine

from client import daemon


def _new_msg_id() -> str:
    return f"client-{uuid.uuid4().hex[:10]}"


def _normalized_load() -> float:
    """1-minute load average as a utilisation ratio (loadavg / cpu count).

    Rides on PONG and METRICS bodies; the node clamps it into 0..1 and folds
    it into the client's ROSTER entry, which is what the dashboard renders.
    ``0.0`` on platforms without ``os.getloadavg`` (Windows).
    """
    try:
        load1 = os.getloadavg()[0]
    except (AttributeError, OSError):
        return 0.0
    return round(load1 / max(1, os.cpu_count() or 1), 3)


class ClientWorker:
    """Owns the node connection and runs commands from the fleet."""

    def __init__(
        self,
        engine: Engine,
        *,
        client_id: str,
        identity: IdentityKey,
        trust: Optional[TrustStore] = None,
        node_host: str = "127.0.0.1",
        node_port: int = 547,
        nodes: Optional[list[tuple[str, int]]] = None,
        metrics_interval_s: float = 2.0,
        base_reconnect_s: float = 1.0,
        max_reconnect_s: float = 30.0,
        logger=None,
        data_dir: Optional[pathlib.Path] = None,
        self_path: Optional[str] = None,
    ):
        self._engine = engine
        self._client_id = client_id
        self._identity = identity
        self._trust = trust
        #: Ordered candidate nodes. ``nodes`` (list of ``(host, port)``)
        #: wins over the single ``node_host``/``node_port`` pair — the
        #: pair form stays for direct/legacy callers (the tests construct
        #: workers with it); client/main.py always passes ``nodes``.
        #: ``_cursor`` points at the candidate the next attempt uses and
        #: only advances on a *failed* connect (a plain disconnect retries
        #: the same candidate first).
        if nodes:
            self._candidates = [(str(h), int(p)) for h, p in nodes]
        else:
            self._candidates = [(node_host, int(node_port))]
        self._cursor = 0
        self._metrics_interval = float(metrics_interval_s)
        self._base_reconnect = float(base_reconnect_s)
        self._max_reconnect = float(max_reconnect_s)
        self._logger = logger or get_logger("client.worker")
        #: ``data_dir`` + ``self_path``: the ``destroy`` teardown targets
        #: (main.py passes them; ``None`` ⇒ nothing to wipe — the worker
        #: used standalone, e.g. in tests).
        self._data_dir = data_dir
        self._self_path = self_path
        #: Exit reason set by the shutdown/detach/destroy commands; the
        #: run() finally turns it into the GOODBYE reason, and the
        #: post-loop behaviour follows it (idle standalone / wipe + exit).
        self._exit_reason: Optional[str] = None
        self._stop = asyncio.Event()
        self._conn: Optional[Connection] = None
        self._redirect: list[tuple[str, int]] = []
        self._started_ts = time.time()
        self._background: set[asyncio.Task] = set()
        #: attack_id -> the envelope id of the attack COMMAND (for its final
        #: RESPONSE), and attack_id -> the live metrics-stream task.
        self._stream_cmds: dict[str, Optional[str]] = {}
        self._stream_tasks: dict[str, asyncio.Task] = {}
        #: attack_id -> (cmd_id, response body) for attacks that finished
        #: while the connection was down; flushed on the next reconnect.
        self._pending_responses: dict[str, tuple[Optional[str], dict]] = {}

    # -- lifecycle ----------------------------------------------------------- #
    @property
    def client_id(self) -> str:
        return self._client_id

    def request_stop(self) -> None:
        self._stop.set()

    async def run(self) -> None:
        """Connect loop: handshake → register → serve → (backoff) reconnect.

        Candidate failover: a failed connect steps the cursor to the next
        candidate (cycling); a successful connect pins the cursor there, so
        a later disconnect retries that node first.

        Exit modes — each says its GOODBYE reason on the way out:
        ``shutdown`` (request_stop, graceful), ``detach`` (then idle
        standalone until request_stop — no reconnect), ``destroy`` (then
        remove the startup entry + wipe the data footprint and exit).
        ``detach``/``destroy`` skip the reconnect backoff entirely.
        """
        self._stop = asyncio.Event()
        attempt = 0
        while not self._stop.is_set():
            host, port = self._next_node()
            try:
                conn = await asyncio.to_thread(self._connect, host, port)
            except (OSError, HandshakeError, ValueError) as exc:
                attempt += 1
                self._advance_candidate()
                delay = self._backoff_delay(attempt)
                self._logger.warning(
                    f"node {host}:{port} unreachable ({exc!r}) — "
                    f"retry {attempt} in {delay:.1f}s"
                )
                await self._sleep_or_stop(delay)
                continue
            attempt = 0
            self._conn = conn
            self._logger.info(
                f"connected to node {host}:{port} as {self._client_id}"
            )
            # First frame after handshake: pin the client_id with the node.
            self._safe_send(
                conn,
                envelope(
                    MsgType.COMMAND,
                    {"kind": "register", "client_id": self._client_id},
                    msg_id=_new_msg_id(),
                ),
            )
            # Resume streaming for any attack still owned by this client —
            # METRICS went silent with the old connection otherwise.
            self._reattach_streams()
            try:
                await self._serve(conn)
            except Exception as exc:  # defensive — the serve loop is robust
                self._logger.debug(f"serve loop error: {exc!r}")
            finally:
                reason = self._exit_reason or (
                    "shutdown" if self._stop.is_set() else None)
                if reason:
                    self._safe_send(
                        conn,
                        envelope(
                            MsgType.GOODBYE,
                            {"reason": reason,
                             "client_id": self._client_id},
                        ),
                    )
                conn.close()
                self._conn = None
            if self._exit_reason == "detach":
                # Standalone: no reconnect — idle while engine tasks finish
                # any in-flight attack; ends only via request_stop.
                await self._idle_detached()
                break
            if self._exit_reason is not None or self._stop.is_set():
                break
            attempt += 1
            delay = self._backoff_delay(attempt)
            self._logger.warning(
                f"node connection lost — reconnect {attempt} in {delay:.1f}s"
            )
            await self._sleep_or_stop(delay)
        if self._exit_reason == "destroy":
            self._teardown_destroy()
        self._logger.info("client stopped")

    def _connect(self, host: str, port: int) -> Connection:
        sock = socket.create_connection((host, port), timeout=10)
        try:
            conn, _peer_id, _role = handshake(
                sock,
                self._identity,
                EphemeralKey(),
                "client",
                initiator=True,
                trust=self._trust,
                peername=f"{host}:{port}",
                name=self._client_id,
                timeout=10,
            )
            return conn
        except Exception:
            sock.close()
            raise

    def _next_node(self) -> tuple[str, int]:
        if self._redirect:
            host, port = self._redirect.pop(0)
            return host, port
        host, port = self._candidates[self._cursor % len(self._candidates)]
        return host, port

    def _advance_candidate(self) -> None:
        """The current candidate failed to connect — step to the next one
        (cycling). No-op with a single candidate (the legacy behaviour:
        retry it forever)."""
        if len(self._candidates) > 1:
            self._cursor = (self._cursor + 1) % len(self._candidates)

    def _backoff_delay(self, attempt: int) -> float:
        delay = min(
            self._max_reconnect,
            self._base_reconnect * (2 ** (attempt - 1)),
        )
        return delay * (0.75 + random.random() * 0.5)  # jitter

    async def _sleep_or_stop(self, delay: float) -> None:
        try:
            await asyncio.wait_for(self._stop.wait(), timeout=delay)
        except asyncio.TimeoutError:
            pass

    async def _idle_detached(self) -> None:
        """Standalone idle loop (after ``detach``): keep the event loop
        alive — engine tasks finish any in-flight attack on their own —
        until request_stop ends the process. Telemetry pushes tolerate the
        dead connection (``_safe_send`` drops them; a final RESPONSE that
        lands while detached is held in ``_pending_responses``, never
        flushed — nothing is tracked any more)."""
        self._logger.info(
            "detached — standalone (no node); in-flight attacks finish "
            "on their own"
        )
        while not self._stop.is_set():
            await self._sleep_or_stop(0.5)

    def _teardown_destroy(self) -> None:
        """``destroy``: wipe this client's footprint — the startup entry
        (Run key / systemd-user unit / XDG desktop; unregistered WITHOUT a
        stop job, since this process IS the service and is about to exit),
        the data dir (identity keys, trust, config, log, pid,
        ``vault.key``) and, for packaged builds, the artifact itself plus
        any container sidecar (``<name>.enc``; best-effort: Windows marks
        a running exe for pending delete; source-tree runs keep the data
        dir only). The next run regenerates a fresh identity/config — and,
        for built clients, re-installs the startup entry on the next bare
        run (the appliance self-heals)."""
        self._logger.info("destroy — wiping data footprint")
        try:
            self._logger.info(daemon.autostart("uninstall", stop=False))
        except Exception as exc:   # best-effort — never block the wipe
            self._logger.warning(
                f"destroy — autostart uninstall failed: {exc}")
        if self._data_dir is not None:
            shutil.rmtree(self._data_dir, ignore_errors=True)
        if self._self_path:
            base = pathlib.Path(self._self_path)
            for target in (base, base.with_name(base.name + ".enc")):
                try:
                    target.unlink(missing_ok=True)
                except OSError:
                    pass

    # -- serve loop ------------------------------------------------------------ #
    async def _serve(self, conn: Connection) -> None:
        loop = asyncio.get_running_loop()
        queue: asyncio.Queue = asyncio.Queue()

        def pump() -> None:
            try:
                while True:
                    env = conn.recv()  # blocking — reader thread
                    if env is None:
                        break
                    loop.call_soon_threadsafe(queue.put_nowait, env)
            except (OSError, ValueError):
                pass  # socket closed under us (shutdown path) — treat as EOF
            finally:
                loop.call_soon_threadsafe(queue.put_nowait, None)

        threading.Thread(
            target=pump, daemon=True, name="client-reader"
        ).start()

        while not self._stop.is_set():
            try:
                env = await asyncio.wait_for(queue.get(), timeout=0.5)
            except asyncio.TimeoutError:
                continue
            if env is None:  # EOF — node closed
                break
            closer = await self._dispatch(conn, env)
            if closer:
                break

    async def _dispatch(self, conn: Connection, env: dict) -> bool:
        """Handle one envelope; True => close the connection (reconnect)."""
        mt = mtype(env)
        body = body_of(env)
        if mt == MsgType.COMMAND:
            kind = body.get("kind", "")
            target_client = body.get("target_client")
            if target_client and target_client != self._client_id:
                return False  # routed elsewhere (node relay bug guard)
            if kind == "attack":
                self._cmd_attack(conn, env, body)
            elif kind == "stop":
                attack_id = body.get("attack_id", "")
                stopped = self._engine.stop(attack_id)
                self._respond(
                    conn,
                    env.get("id"),
                    {
                        "attack_id": attack_id,
                        "kind": "stop",
                        "status": "stopped" if stopped else "not_found",
                        "client_id": self._client_id,
                    },
                )
            elif kind == "shutdown":
                self._respond(
                    conn, env.get("id"),
                    {"kind": "shutdown", "status": "ok",
                     "client_id": self._client_id},
                )
                self.request_stop()  # the existing graceful-exit path
            elif kind == "detach":
                self._respond(
                    conn, env.get("id"),
                    {"kind": "detach", "status": "ok",
                     "client_id": self._client_id},
                )
                self._exit_reason = "detach"
                return True  # close → GOODBYE "detach" → idle standalone
            elif kind == "destroy":
                self._respond(
                    conn, env.get("id"),
                    {"kind": "destroy", "status": "ok",
                     "client_id": self._client_id},
                )
                self._engine.stop_all()  # decisive — in-flight attacks die
                self._exit_reason = "destroy"
                return True  # close → GOODBYE "destroy" → exit + wipe
            elif kind == "exec":
                self._spawn(self._cmd_exec(conn, env, body))
            elif kind == "payload":
                self._spawn(self._cmd_payload(conn, env, body))
            elif kind == "ping":
                self._send(conn, envelope(
                    MsgType.PONG,
                    {"client_id": self._client_id, "load": _normalized_load()},
                    msg_id=env.get("id")))
            elif kind == "register":
                pass  # node echoing our registration — nothing to do
            else:
                self._respond(
                    conn,
                    env.get("id"),
                    {
                        "kind": kind,
                        "status": "error",
                        "error": f"unknown command kind {kind!r}",
                        "client_id": self._client_id,
                    },
                )
        elif mt == MsgType.PING:
            self._send(conn, envelope(
                MsgType.PONG,
                {"client_id": self._client_id, "load": _normalized_load()},
                msg_id=env.get("id")))
        elif mt == MsgType.PONG:
            pass
        elif mt == MsgType.ERROR:
            self._logger.warning(
                f"node error: {body.get('message', '?')} "
                f"(code={body.get('code', '?')})"
            )
        elif mt == MsgType.REDIRECT:
            nodes = body.get("nodes") or []
            parsed = []
            for entry in nodes:
                try:
                    host, port = split_host_port(str(entry))
                except ValueError:
                    continue
                parsed.append((host, port if port is not None else 547))
            if parsed:
                self._redirect = parsed
                self._logger.info(
                    f"REDIRECT ({body.get('reason', '?')}) — "
                    f"will reconnect via {nodes}"
                )
                return True
        elif mt == MsgType.GOODBYE:
            self._logger.info(f"node goodbye: {body.get('reason', '?')}")
            return True
        # ROSTER / MESH / AUTH frames are node↔controller/mesh concerns — ignore.
        return False

    # -- command handlers -------------------------------------------------------- #
    def _spawn(self, coro) -> None:
        task = asyncio.create_task(coro)
        self._background.add(task)
        task.add_done_callback(self._background.discard)

    def _spawn_stream(self, attack_id: str) -> None:
        """(Re)start the metrics/response stream task for *attack_id*.

        One live task per attack: an older one (still streaming on a dead
        connection) is cancelled first; its ``finally`` leaves the new
        entry in place because it checks task identity.
        """
        old = self._stream_tasks.get(attack_id)
        if old is not None and not old.done():
            old.cancel()
        task = asyncio.create_task(self._stream_attack(attack_id))
        self._stream_tasks[attack_id] = task
        self._background.add(task)
        task.add_done_callback(self._background.discard)

    def _reattach_streams(self) -> None:
        """After a (re)connect: resume streaming for every attack this
        client still owns. Without this a node restart or dropped
        connection would silence METRICS forever and lose the final
        RESPONSE — the controller would watch an attack it never sees
        finish."""
        # First: flush responses that completed while the line was down.
        for attack_id, (cmd_id, body) in list(self._pending_responses.items()):
            self._safe_send(
                self._conn, envelope(MsgType.RESPONSE, body, msg_id=cmd_id)
            )
            self._pending_responses.pop(attack_id, None)
        for attack_id in list(self._stream_cmds):
            if self._engine.attack_running(attack_id):
                self._spawn_stream(attack_id)

    def _cmd_attack(self, conn: Connection, env: dict, body: dict) -> None:
        try:
            spec = AttackSpec(
                method=body.get("method", "GET"),
                target=body.get("url") or body.get("target", ""),
                duration=float(body.get("duration", 0) or 0),
                concurrency=int(body.get("concurrency", 0) or 0),
                rate=float(body.get("rate", 0) or 0),
                options=body.get("options") or {},
                attack_id=body.get("attack_id", "") or "",
            )
        except (TypeError, ValueError) as exc:
            self._respond(
                conn, env.get("id"),
                {"kind": "attack", "status": "error", "error": str(exc),
                 "client_id": self._client_id},
            )
            return
        try:
            attack_id = self._engine.start(spec)
        except (KeyError, ValueError) as exc:
            self._respond(
                conn, env.get("id"),
                {"attack_id": spec.attack_id, "kind": "attack",
                 "status": "error", "error": str(exc),
                 "client_id": self._client_id},
            )
            return
        self._stream_cmds[attack_id] = env.get("id")
        self._spawn_stream(attack_id)

    async def _stream_attack(self, attack_id: str) -> None:
        """Stream METRICS every ~2 s; RESPONSE with the final snapshot.

        Sends ride the *current* connection (``self._conn``), so a mid-
        attack reconnect does not silence the stream; the task itself is
        re-spawned per connection by :meth:`_reattach_streams`.
        """
        cmd_id = self._stream_cmds.get(attack_id)
        task = self._stream_tasks.get(attack_id)
        try:
            while self._engine.attack_running(attack_id):
                conn = self._conn
                if conn is not None:
                    snap = self._engine.get_metrics(attack_id)
                    payload = snap.to_dict()
                    payload["client_id"] = self._client_id
                    payload["load"] = _normalized_load()
                    self._safe_send(conn, envelope(MsgType.METRICS, payload))
                await asyncio.sleep(self._metrics_interval)
            snap = self._engine.get_metrics(attack_id)
            payload = snap.to_dict()
            payload["client_id"] = self._client_id
            payload["load"] = _normalized_load()
            attack = self._engine.get_attack(attack_id)
            if attack and attack.stop_requested:
                status = "stopped"
            elif snap.ok == 0 and snap.error > 0:
                status = "error"  # the attack ran but never succeeded
            else:
                status = "ok"
            elapsed = max(time.time() - (attack.started_ts if attack else 0), 0.001)
            result = {
                "sent": snap.sent,
                "ok": snap.ok,
                "error": snap.error,
                "timeout": snap.timeout,
                "shed": snap.shed,
                "req_s": round(snap.sent / elapsed, 1),
                "p95_ms": snap.latency.p95,
                "bytes_in": snap.bytes_in,
                "bytes_out": snap.bytes_out,
            }
            response_body = {
                "attack_id": attack_id,
                "kind": "attack",
                "status": status,
                "result": result,
                "error": None,
                "client_id": self._client_id,
            }
            if self._conn is None:
                # Finished while disconnected: hold it for the reconnect.
                self._pending_responses[attack_id] = (cmd_id, response_body)
            else:
                self._safe_send(
                    self._conn,
                    envelope(MsgType.RESPONSE, response_body, msg_id=cmd_id),
                )
        finally:
            # Only tear the bookkeeping down if *this* task still owns it
            # (a cancelled replacement keeps the entries alive).
            if task is not None and self._stream_tasks.get(attack_id) is task:
                self._stream_tasks.pop(attack_id, None)
                self._stream_cmds.pop(attack_id, None)
            if not self._engine.attack_running(attack_id):
                self._engine.remove(attack_id)

    async def _cmd_exec(self, conn: Connection, env: dict, body: dict) -> None:
        cmd = body.get("cmd", "")
        proc = None
        try:
            proc = await asyncio.create_subprocess_shell(
                cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=30)
            result = {
                "stdout": out.decode(errors="replace")[:8192],
                "code": proc.returncode,
            }
            status = "ok"
        except asyncio.TimeoutError:
            # Without kill() the process (and its output pipe) survives.
            if proc is not None:
                try:
                    proc.kill()
                    await proc.wait()
                except Exception:
                    pass
            result = {"stdout": "",
                      "code": proc.returncode if proc is not None else -1,
                      "error": "timed out after 30s"}
            status = "error"
        except Exception as exc:
            result = {"stdout": "", "code": -1}
            status = "error"
            result["error"] = str(exc)
        self._respond(
            conn, env.get("id"),
            {"kind": "exec", "status": status, "result": result,
             "client_id": self._client_id},
        )

    async def _cmd_payload(self, conn: Connection, env: dict, body: dict) -> None:
        name = body.get("payload", "")
        args = body.get("args") or {}
        if name == "sysinfo":
            result = {
                "host": socket.gethostname(),
                "pid": os.getpid(),
                "uptime_s": round(time.time() - self._started_ts, 1),
                "loadavg": [round(x, 2) for x in os.getloadavg()],
                "client_id": self._client_id,
            }
            status = "ok"
        elif name == "sleep":
            seconds = float(args.get("seconds", 1))
            await asyncio.sleep(seconds)
            result = {"slept": seconds, "client_id": self._client_id}
            status = "ok"
        elif name == "echo":
            result = {"text": args.get("text", ""),
                      "client_id": self._client_id}
            status = "ok"
        else:
            result = {"client_id": self._client_id}
            status = "error"
            result["error"] = f"unknown payload {name!r}"
        self._respond(
            conn, env.get("id"),
            {"kind": "payload", "status": status, "result": result,
             "client_id": self._client_id},
        )

    # -- transport helpers -------------------------------------------------------- #
    def _send(self, conn: Connection, env: dict) -> None:
        conn.send(env)

    def _safe_send(self, conn: Optional[Connection], env: dict) -> None:
        if conn is None:
            return
        try:
            conn.send(env)
        except (OSError, ValueError) as exc:
            self._logger.debug(f"send failed (conn dead?): {exc!r}")

    def _respond(
        self, conn: Connection, cmd_id: Optional[str], body: dict
    ) -> None:
        self._safe_send(conn, envelope(MsgType.RESPONSE, body, msg_id=cmd_id))
