"""Squall node — the TCP server: serves clients, commands controllers, meshes nodes.

ONE listener (``[server] host/port``, default ``0.0.0.0:547``) accepts
**controller**, **client** and **node** (mesh) roles, dispatched by the ``role``
from the core handshake.

Threading model
---------------
One blocking reader thread per connection: ``core.Connection`` is a
blocking API, so each accepted socket gets a pump loop that dispatches
envelopes inline (sends are lock-protected per connection). Background
threads:

* ``accept``    — accept + handshake (short-lived thread per inbound),
                  then spawn the conn pump;
* ``keepalive`` — PING every ``[keepalive] interval_s``; reap connections
                  silent for ``timeout_s``; sweep stale relay correlations;
* ``roster``    — push ROSTER to every connected controller every
                  ``[roster] interval_s`` (also pushed on every change);
* ``node-mesh`` — gossip + peer reconnects (see :mod:`node.mesh`).

Cross-connection state (served clients, controller set, relay correlations) lives
under one ``RLock``. ``core.Connection.send`` already serialises whole
frames under its own lock (seq + nonce + encrypt + sendall), so concurrent
senders on one connection cannot interleave. Fleet sends go through
:meth:`NodeServer.send_env`, which reaps a handle whose write fails;
mesh-peer and handshake sends go directly on the conn — equally safe.

Routing
-------
* A COMMAND from a controller for a **local** client is delivered directly; its
  RESPONSE/METRICS is fanned out to *all* connected controllers (simplest —
  controllers filter by envelope ``id`` / ``attack_id``).
* A COMMAND for a **remote** client is relayed over the mesh-peer
  connection (see :mod:`node.mesh`); the response travels back the same
  way via the ``_relay_origin`` correlation, then out to the controllers.
* A client's first frame after handshake is ``COMMAND{"kind":"register",
  "client_id": ...}`` (agreed with the client): the node learns the
  client_id there, pushes ROSTER, and does *not* relay it. Any later
  COMMAND/METRICS/RESPONSE body carrying ``"client_id"`` is accepted as a
  fallback; a register without ``client_id`` derives one from the client's
  identity pubkey (first 12 hex), mirroring the contract's default.

Self-healing
------------
EOF or keepalive timeout marks a connection dead. When a mesh *peer*
dies, the clients it served become orphans in the mesh; the next such
client to register on this node receives a ``REDIRECT`` to a surviving
peer (the one serving the fewest clients).
"""
from __future__ import annotations

import socket
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Optional

from core import (
    EphemeralKey,
    HandshakeError,
    IdentityKey,
    MsgType,
    body_of,
    envelope,
    get_logger,
    handshake,
    mtype,
)

from .mesh import Mesh

#: Default config, written to ``node/data/node.toml`` on first run.
DEFAULTS = {
    "identity": {"name": "node-1"},
    "server": {"host": "0.0.0.0", "port": 547},
    "mesh": {"peers": []},
    "gossip": {"interval_s": 10},
    "keepalive": {"interval_s": 10, "timeout_s": 30},
    "roster": {"interval_s": 15},
}

#: Correlation TTL for relayed commands (swept by the keepalive thread).
_CORRELATION_TTL = 180.0

_ROLES = ("controller", "client", "node")


@dataclass(eq=False)  # identity semantics: handles live in sets/lists
class ConnHandle:
    """Bookkeeping for one accepted connection (any role)."""

    conn: object                       # core.frame.Connection
    role: str                          # "controller" | "client" | "node"
    addr: str                          # peer "host:port"
    peer_id: bytes = b""               # peer Ed25519 identity pubkey (raw)
    controller_id: str = ""                  # derived controller id (first 12 hex)
    client_id: Optional[str] = None    # learned client client_id
    since: float = field(default_factory=time.time)
    last_rx: float = field(default_factory=time.time)
    load: float = 0.0
    alive: bool = True
    cleaned: bool = False


def _report_addr(host: str, port: int) -> str:
    """The address this node tells peers to dial it on."""
    if host not in ("0.0.0.0", "", "*"):
        return f"{host}:{port}"
    try:
        return f"{socket.gethostbyname(socket.gethostname())}:{port}"
    except OSError:
        return f"127.0.0.1:{port}"


class NodeServer:
    """Listener + conn registry + roster + command routing; owns a Mesh."""

    def __init__(self, *, identity: IdentityKey, cfg: dict,
                 trust=None, logger=None):
        self.identity = identity
        self.log = logger or get_logger("node")
        self.name = str((cfg.get("identity") or {}).get("name") or "node-1")

        scfg = cfg.get("server") or {}
        self.host = str(scfg.get("host", "0.0.0.0"))
        self.port = int(scfg.get("port", 547))

        ka = cfg.get("keepalive") or {}
        self.ka_interval = max(1.0, float(ka.get("interval_s", 10)))
        self.ka_timeout = max(self.ka_interval, float(ka.get("timeout_s", 30)))
        self.roster_interval = max(1.0, float((cfg.get("roster") or {}).get("interval_s", 15)))
        self.trust = trust

        self.report_addr = _report_addr(self.host, self.port)

        self._clients: dict[str, ConnHandle] = {}
        self._controllers: set[ConnHandle] = set()
        self._all: set[ConnHandle] = set()
        # envelope id -> (ts, target_client)  — commands WE relayed onward
        self._pending: dict[str, tuple] = {}
        # envelope id -> (ts, peer handle)   — commands a peer relayed to us
        self._relay_origin: dict[str, tuple] = {}
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._done = threading.Event()
        self._sock: Optional[socket.socket] = None
        self._threads: list[threading.Thread] = []

        self.mesh = Mesh(server=self, identity=identity, cfg=cfg, logger=self.log)

    # -- addressing / introspection ------------------------------------------- #
    @property
    def bind_addr(self) -> str:
        return f"{self.host}:{self.port}"

    @property
    def self_addrs(self) -> set[str]:
        """Addresses by which *this* node may be known (filtered in gossip)."""
        addrs = {self.report_addr, f"{self.host}:{self.port}"}
        if self.host in ("0.0.0.0", "", "*"):
            addrs |= {f"127.0.0.1:{self.port}", f"localhost:{self.port}"}
        return addrs

    def local_client_ids(self) -> set[str]:
        with self._lock:
            return set(self._clients)

    def local_load(self) -> float:
        with self._lock:
            if not self._clients:
                return 0.0
            return sum(h.load for h in self._clients.values()) / len(self._clients)

    # -- lifecycle -------------------------------------------------------------- #
    def start(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((self.host, self.port))
        except OSError as e:
            sock.close()
            raise RuntimeError(f"cannot bind {self.host}:{self.port}: {e}") from e
        sock.listen(128)
        self._sock = sock

        self.mesh.start()
        self._spawn(self._accept_loop, "accept")
        self._spawn(self._keepalive_loop, "keepalive")
        self._spawn(self._roster_loop, "roster")
        self.log.info(f"node '{self.name}' listening on {self.bind_addr} "
                      f"(report {self.report_addr})")

    def _spawn(self, fn: Callable, name: str) -> threading.Thread:
        t = threading.Thread(target=fn, daemon=True, name=f"node-{name}")
        t.start()
        self._threads.append(t)
        return t

    def request_stop(self) -> None:
        self._stop.set()

    def run_until_stopped(self) -> None:
        """Block until :meth:`request_stop` (or :meth:`stop`), then shut down."""
        self._stop.wait()
        self.stop()

    def stop(self) -> None:
        if self._done.is_set():
            return
        self._stop.set()
        self.mesh.stop()
        with self._lock:
            handles = list(self._all)
        for h in handles:
            self.send_env(h, envelope(MsgType.GOODBYE, {"reason": "shutdown"}))
            try:
                h.conn.close()
            except OSError:
                pass
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
        me = threading.current_thread()
        for t in self._threads:
            if t is not me:
                t.join(timeout=2.0)
        self._done.set()
        self.log.info(f"node '{self.name}' stopped")

    # -- accept / handshake ------------------------------------------------------ #
    def _accept_loop(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                sock, addr = self._sock.accept()
            except OSError:
                break
            threading.Thread(target=self._inbound, args=(sock, addr),
                             daemon=True, name=f"node-inbound-{addr[1]}").start()

    def _inbound(self, sock: socket.socket, addr: tuple) -> None:
        peername = f"{addr[0]}:{addr[1]}"
        try:
            conn, peer_id, peer_role = handshake(
                sock, self.identity, EphemeralKey(), "node",
                initiator=False, trust=self.trust, peername=peername,
                name=self.name, timeout=10,
            )
        except (HandshakeError, OSError, ValueError) as e:
            self.log.debug(f"handshake failed from {peername}: {e}")
            try:
                sock.close()
            except OSError:
                pass
            return
        self.adopt(conn, peername, peer_role, peer_id)

    def adopt(self, conn, addr: str, role: str, peer_id: bytes = b"") -> Optional[ConnHandle]:
        """Register a post-handshake connection and start its pump thread.

        Used by the inbound path and by :mod:`node.mesh` for outbound
        peer dials. Returns the handle (None for an unknown role).
        """
        h = ConnHandle(conn=conn, role=role, addr=addr, peer_id=peer_id)
        if role not in _ROLES:
            self.log.warning(f"unknown role {role!r} from {addr} — closing")
            self.send_env(h, envelope(MsgType.ERROR,
                                      {"message": f"unknown role {role!r}",
                                       "code": "bad-role"}))
            try:
                conn.close()
            except OSError:
                pass
            return None
        if role == "controller":
            # Prefer the name the controller put in its hello (contract §2);
            # fall back to the contract's pubkey-hash derivation.
            h.controller_id = conn.peer_name or peer_id.hex()[:12]
            with self._lock:
                self._controllers.add(h)
        with self._lock:
            self._all.add(h)
        if role == "node":
            self.mesh.on_inbound(h)
        self.log.info(f"{role} connected from {addr}"
                      + (f" as controller '{h.controller_id}'" if role == "controller" else ""))
        threading.Thread(target=self._conn_pump, args=(h,), daemon=True,
                         name=f"node-{role}-{addr}").start()
        if role == "controller":
            # A controller connecting after clients are already served would
            # otherwise sit on an empty roster until the next [roster]
            # tick; hand it the current client list right away.
            self._push_roster()
        return h

    # -- conn pump --------------------------------------------------------------- #
    def send_env(self, h: ConnHandle, env: dict) -> bool:
        """Thread-safe envelope send on one handle; False if peer is gone."""
        try:
            h.conn.send(env)
            return True
        except OSError:
            h.alive = False
            return False

    def _conn_pump(self, h: ConnHandle) -> None:
        dispatch: dict[str, Callable] = {
            "controller": self._dispatch_controller,
            "client": self._dispatch_client,
            "node": self._dispatch_peer,
        }
        fn = dispatch[h.role]
        try:
            while not self._stop.is_set() and h.alive:
                try:
                    env = h.conn.recv()
                except OSError:
                    break
                if env is None:
                    break  # clean EOF (or undecryptable frame)
                h.last_rx = time.time()
                try:
                    t = mtype(env)
                except (KeyError, ValueError):
                    self.log.debug(f"bad envelope from {h.addr}: {env!r}")
                    continue
                if t == MsgType.PING:
                    self.send_env(h, envelope(MsgType.PONG))
                    continue
                if t == MsgType.PONG:
                    # A client's PONG is its idle telemetry carrier: the
                    # worker folds its load ratio in there (the pump
                    # intercepts PONG before dispatch, so extract it here).
                    if h.role == "client":
                        pb = body_of(env)
                        if "load" in pb:
                            self._note_load(h, pb)
                    continue
                if t == MsgType.GOODBYE:
                    self.log.debug(f"{h.role} {h.addr} said goodbye")
                    break
                try:
                    fn(h, env)
                except Exception:
                    self.log.exception(f"dispatch failed for {h.role} {h.addr}")
        finally:
            self._cleanup(h)

    def _cleanup(self, h: ConnHandle) -> None:
        if h.cleaned:
            return
        h.cleaned = True
        h.alive = False
        roster_changed = False
        with self._lock:
            self._all.discard(h)
            if h.role == "client":
                if h.client_id is not None and self._clients.get(h.client_id) is h:
                    del self._clients[h.client_id]
                    roster_changed = True
            elif h.role == "controller":
                self._controllers.discard(h)
        if roster_changed:
            self._push_roster()
        if h.role == "node":
            self.mesh.on_peer_death(h)
        try:
            h.conn.close()
        except OSError:
            pass
        self.log.debug(f"{h.role} {h.addr} closed")

    # -- controller side ------------------------------------------------------------------ #
    def _dispatch_controller(self, h: ConnHandle, env: dict) -> None:
        t = mtype(env)
        if t == MsgType.COMMAND:
            self._route_command(h, env, body_of(env))
        elif t in (MsgType.RESPONSE, MsgType.METRICS):
            self.log.debug(f"controller '{h.controller_id}' sent {t.value} (ignored)")
        # MESH/ROSTER/REDIRECT from a controller: nothing to do.

    def _route_command(self, src: ConnHandle, env: dict, body: dict) -> None:
        """Route one COMMAND from *src* (a controller or a relaying peer)."""
        env_id = env.get("id")
        target = body.get("target_client")

        if src.role == "node" and env_id:
            # Remember where this command came from so its RESPONSE/METRICS
            # can travel back along the relay path.
            with self._lock:
                self._relay_origin[env_id] = (time.time(), src)

        if not target:
            # No target: broadcast to every locally served client.
            with self._lock:
                clients = list(self._clients.values())
            for s in clients:
                self.send_env(s, env)
            self.log.debug(f"broadcast COMMAND id={env_id} to {len(clients)} local client(s)")
            return

        target = str(target)
        with self._lock:
            local = self._clients.get(target)
        if local is not None and local.alive:
            self.send_env(local, env)
            return

        # Not local — relay via the mesh to the peer serving it.
        addr = self.mesh.peer_for_client(target)
        if addr is not None and self.mesh.relay_command(env, target):
            if env_id:
                with self._lock:
                    self._pending[env_id] = (time.time(), target)
            self.log.debug(f"relayed COMMAND '{target}' via mesh peer {addr}")
            return

        self.send_env(src, envelope(
            MsgType.ERROR,
            {"message": f"no route to client '{target}'", "code": "no-route",
             "attack_id": body.get("attack_id")},
            msg_id=env_id))

    # -- client side -------------------------------------------------------------------- #
    def _note_load(self, h: ConnHandle, body: dict) -> None:
        """Fold a client-reported load ratio into its handle (ROSTER + mesh
        gossip pick it up from there; the client sends loadavg/cores)."""
        try:
            h.load = max(0.0, min(1.0, float(body["load"])))
        except (TypeError, ValueError):
            pass

    def _dispatch_client(self, h: ConnHandle, env: dict) -> None:
        t = mtype(env)
        body = body_of(env)

        if "load" in body:
            self._note_load(h, body)

        if t == MsgType.COMMAND:
            if body.get("kind") == "register":
                # The client's first frame: learn its client_id, do NOT relay.
                self._register_client(h, body, env.get("id"))
                return
            cid = body.get("client_id")
            if cid:
                self._learn_client_cid(h, str(cid))  # fallback learning
            return

        if t in (MsgType.RESPONSE, MsgType.METRICS):
            cid = body.get("client_id")
            if cid:
                self._learn_client_cid(h, str(cid))  # fallback learning
            self._return_upstream(env)
            return
        # REDIRECT echoed back / anything else: ignore.

    def _register_client(self, h: ConnHandle, body: dict, env_id) -> None:
        cid = body.get("client_id")
        if not cid:
            # Contract default: short hash of the identity pubkey.
            cid = h.peer_id.hex()[:12]
            self.log.info(f"client {h.addr} registered without client_id — "
                          f"derived '{cid}' from its identity")
        cid = str(cid)
        self._learn_client_cid(h, cid)
        # Ack so the client can correlate (echoes the envelope id when set).
        self.send_env(h, envelope(
            MsgType.RESPONSE,
            {"status": "ok", "client_id": cid, "node_id": self.name},
            msg_id=env_id))
        # Self-healing: was this client orphaned by a dead peer? Redirect it
        # to a survivor (the peer serving the fewest clients).
        if self.mesh.take_orphan(cid):
            target = self.mesh.pick_failover_peer()
            if target:
                self.log.info(f"redirecting client '{cid}' ({h.addr}) to {target}")
                self.send_env(h, envelope(
                    MsgType.REDIRECT, {"nodes": [target], "reason": "failover"}))

    def _learn_client_cid(self, h: ConnHandle, cid: str) -> bool:
        """Pin *cid* on this client connection; push ROSTER on change."""
        with self._lock:
            if h.client_id == cid:
                return False
            old = h.client_id
            if old is not None and self._clients.get(old) is h:
                del self._clients[old]
            prev = self._clients.get(cid)
            if prev is not None and prev is not h and prev.alive:
                self.log.warning(f"duplicate client_id '{cid}': "
                                 f"{prev.addr} vs {h.addr} — newest wins")
                # Supersede: close the stale connection so its socket,
                # keepalives and metrics stream die with it (the read loop
                # then EOFs into _cleanup). Without this a restarted client
                # with the same id leaves a pile of live duplicates.
                prev.alive = False
                prev.conn.close()
            h.client_id = cid
            self._clients[cid] = h
        self._push_roster()
        return True

    # -- client -> up (controller and/or relaying peer) ---------------------------------------- #
    def _return_upstream(self, env: dict) -> None:
        """Route a client RESPONSE/METRICS back: to the peer that relayed the
        command it correlates with, else to every connected controller."""
        env_id = env.get("id")
        origin = None
        if env_id:
            with self._lock:
                # Peek, don't pop: one command yields many METRICS frames
                # plus a final RESPONSE, all sharing the envelope id. The
                # entry is reclaimed by the keepalive TTL sweep.
                rec = self._relay_origin.get(env_id)
            if rec is not None:
                origin = rec[1]
        if origin is not None and origin.alive:
            self.send_env(origin, env)
            return
        self._forward_to_controllers(env)

    def _forward_to_controllers(self, env: dict) -> None:
        with self._lock:
            controllers = list(self._controllers)
        for hh in controllers:
            self.send_env(hh, env)

    # -- peer (mesh) side --------------------------------------------------------------- #
    def _dispatch_peer(self, h: ConnHandle, env: dict) -> None:
        t = mtype(env)
        body = body_of(env)
        if t == MsgType.MESH:
            self.mesh.on_gossip(h, body)
            return
        if t == MsgType.COMMAND:
            # A relayed command from another node: deliver locally or relay
            # it further. _route_command records the relay origin.
            self._route_command(h, env, body)
            return
        if t in (MsgType.RESPONSE, MsgType.METRICS):
            env_id = env.get("id")
            if env_id:
                with self._lock:
                    self._pending.pop(env_id, None)
            cid = body.get("client_id")
            if cid:
                self.mesh.on_relay_response(h, str(cid))
            # Back along the relay path first (the peer that sent us this
            # command), then to our own controllers: a 3-node mesh must not
            # swallow responses at the middle hop.
            self._return_upstream(env)
            return
        if t == MsgType.ERROR:
            # A relayed command failed downstream (no route, client gone):
            # walk it back up so the originating controller sees it.
            self._return_upstream(env)
            return
        # ROSTER/REDIRECT from a peer: ignore.

    # -- roster ------------------------------------------------------------------------- #
    def _push_roster(self) -> None:
        with self._lock:
            clients = [
                {"client_id": cid, "addr": h.addr, "since": h.since, "load": h.load}
                for cid, h in sorted(self._clients.items())
            ]
            controllers = list(self._controllers)
        env = envelope(MsgType.ROSTER, {"node_id": self.name, "clients": clients})
        for hh in controllers:
            self.send_env(hh, env)

    def _roster_loop(self) -> None:
        while not self._stop.wait(self.roster_interval):
            self._push_roster()

    # -- keepalive ------------------------------------------------------------------------ #
    def _keepalive_loop(self) -> None:
        while not self._stop.wait(self.ka_interval):
            now = time.time()
            with self._lock:
                handles = list(self._all)
            for h in handles:
                if not h.alive:
                    continue
                self.send_env(h, envelope(MsgType.PING))
                if now - h.last_rx > self.ka_timeout:
                    self.log.debug(f"keepalive timeout: {h.role} {h.addr}")
                    h.alive = False
                    try:
                        h.conn.close()
                    except OSError:
                        pass
            # Sweep stale relay correlations.
            with self._lock:
                for store in (self._pending, self._relay_origin):
                    for k in [k for k, v in store.items()
                              if now - v[0] > _CORRELATION_TTL]:
                        del store[k]
