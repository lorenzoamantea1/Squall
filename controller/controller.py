"""Controller controller — the brain of the Squall fleet.

Owns every controller→node connection (one self-healing reader thread per node),
maintains the ``client_id → node_id`` roster from ROSTER/MESH pushes, routes
COMMANDs by that map, correlates RESPONSEs by envelope id, collects METRICS
(latest per attack + SQLite rollups + SSE broadcast), tracks active attacks,
and keeps a log-ring buffer for the dashboard and the ``log`` command.

Threading model: no asyncio here — uvicorn owns the main thread's event loop,
the shell owns another thread, and every node link is a blocking reader
thread. Shared state is guarded by one RLock; subscribers get plain
:class:`queue.Queue` objects (SSE drains them from a threadpool).
"""
from __future__ import annotations

import queue
import random
import asyncio
import socket
import threading
import time
import uuid
from collections import deque
from typing import Any, Callable, Optional

from core import (
    EphemeralKey,
    HandshakeError,
    IdentityKey,
    LatencySummary,
    MetricsSnapshot,
    MsgType,
    TrustStore,
    body_of,
    envelope,
    get_logger,
    split_host_port,
    handshake,
    mtype,
)

RECONNECT_BASE_S = 2.0
RECONNECT_MAX_S = 30.0
RECONNECT_JITTER_S = 2.0
LOG_RING_SIZE = 500
EVENT_QUEUE_SIZE = 256
ATTACK_KEEP = 60          # attack records/snapshots kept before pruning
PENDING_TIMEOUT_S = 180.0
SWEEP_INTERVAL_S = 10.0
STALE_ATTACK_S = 45.0     # no METRICS this long => participant is lost


def node_hosts(cfg: dict) -> list[str]:
    """Node addresses from config — accepts ``nodes = [...]`` or
    ``[nodes] hosts = [...]``."""
    m = cfg.get("nodes", {})
    if isinstance(m, list):
        return [str(x) for x in m]
    if isinstance(m, dict):
        return [str(x) for x in m.get("hosts", [])]
    return []


def _merge_attack_results(prev: dict, cur: dict,
                          policy: str = "worst") -> dict:
    """Fold two per-client RESULT dicts into one fleet view: counters and
    bytes sum, rates sum, latency percentiles take the worst client.
    (Last responder used to simply overwrite the first — a 3-client fan-out
    reported one client's numbers.)

    ``policy`` ("worst" default, or "mean" from controller.toml ``[fleet]
    merge``) chooses how p95/p99/max fold: worst keeps the tail honest for
    a DDoS console; mean averages the two sides (an approximation — the
    fold is incremental, so it is not the exact K-client mean).
    """
    out = dict(cur)
    for k in ("sent", "ok", "error", "timeout", "shed", "bytes_in",
              "bytes_out"):
        if k in prev or k in cur:
            out[k] = int(prev.get(k) or 0) + int(cur.get(k) or 0)
    if "req_s" in prev or "req_s" in cur:
        out["req_s"] = round(float(prev.get("req_s") or 0)
                             + float(cur.get("req_s") or 0), 1)
    for k in ("p95_ms", "p99_ms", "max_ms"):
        if k in prev or k in cur:
            a = float(prev.get(k) or 0)
            b = float(cur.get(k) or 0)
            out[k] = max(a, b) if policy != "mean" else round((a + b) / 2, 2)
    return out


class ControllerError(Exception):
    pass


class _Pending:
    """A COMMAND waiting for its correlated RESPONSE."""

    __slots__ = ("event", "result", "deadline")

    def __init__(self, deadline: float):
        self.event = threading.Event()
        self.result: Optional[dict] = None
        self.deadline = deadline


class NodeLink:
    """One controller→node connection with self-healing reconnect.

    Connects (blocking), runs the core handshake as ``role="controller"``, then
    reads envelopes forever; on EOF/error it backs off (exponential + jitter)
    and reconnects. ``send`` is safe from any thread (the Connection's send
    path is lock-protected).
    """

    def __init__(self, ctrl: "Controller", addr: str):
        self.ctrl = ctrl
        self.addr = addr
        self.conn = None
        self.node_id = addr
        self.alive = False
        self.connected_since: float = 0.0
        self.peers: list[str] = []       # mesh peers (from MESH gossip)
        self.load: float = 0.0
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._backoff = RECONNECT_BASE_S

    # -- lifecycle ---------------------------------------------------------- #
    def start(self) -> None:
        self._thread = threading.Thread(
            target=self._run, name=f"node-{self.addr}", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        conn = self.conn
        if conn is not None:
            try:
                conn.send(envelope(MsgType.GOODBYE, {"reason": "shutdown"}))
            except OSError:
                pass
            conn.close()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self._connect_once()
                self._backoff = RECONNECT_BASE_S
            except (OSError, HandshakeError, ValueError) as exc:
                if not self._stop.is_set():
                    self.ctrl.log("warning", f"node {self.addr}: {exc}")
            if self._stop.is_set():
                break
            delay = self._backoff + random.uniform(0, RECONNECT_JITTER_S)
            self._stop.wait(delay)
            self._backoff = min(self._backoff * 2, RECONNECT_MAX_S)
        self.alive = False

    def _connect_once(self) -> None:
        try:
            host, port = split_host_port(self.addr)
        except ValueError:
            host, port = None, None
        if not host or port is None:
            raise ValueError(f"bad node address {self.addr!r}")
        sock = socket.create_connection((host, port), timeout=10)
        sock.settimeout(None)
        conn, _peer_id, peer_role = handshake(
            sock,
            self.ctrl.identity,
            EphemeralKey(),
            "controller",
            initiator=True,
            trust=self.ctrl.trust,
            peername=self.addr,
            name=self.ctrl.controller_id,
            timeout=10,
        )
        self.conn = conn
        self.alive = True
        self.connected_since = time.time()
        self.ctrl.log("info", f"node {self.addr} connected (role {peer_role!r})")
        self.ctrl._emit("topology", self.ctrl.topology())
        try:
            while not self._stop.is_set():
                env = conn.recv()
                if env is None:
                    break  # EOF
                try:
                    self.ctrl._dispatch(self, env)
                except Exception:
                    # A malformed frame must not kill the link thread for
                    # good — mirror the node's pump guard (log + keep
                    # reading; the contract's self-healing promise covers
                    # bad *content*, not just bad transport).
                    self.ctrl.log("warning",
                                  f"node {self.addr}: bad frame {env!r}")
        finally:
            self.alive = False
            self.conn = None
            if not self._stop.is_set():
                # a clean shutdown is not a "link down" event worth a line
                self.ctrl.log("info", f"node {self.addr} link down")
            self.ctrl._emit("topology", self.ctrl.topology())
            conn.close()

    # -- I/O ---------------------------------------------------------------- #
    def send(self, obj: dict) -> None:
        conn = self.conn
        if conn is None:
            raise ControllerError(f"node {self.addr} is not connected")
        conn.send(obj)


class Controller:
    """The controller's fleet brain (thread-safe; see module docstring)."""

    def __init__(self, config: dict, identity: IdentityKey, trust: TrustStore,
                 store=None, controller_id: str = "controller-1", logger=None):
        self.config = config
        fleet_cfg = config.get("fleet") or {}
        self.merge_policy = str(fleet_cfg.get("merge", "worst")).lower()
        if self.merge_policy not in ("worst", "mean"):
            self.merge_policy = "worst"
        self.identity = identity
        self.trust = trust
        self.store = store
        self.controller_id = controller_id
        self.log_ = logger or get_logger("controller")

        self._lock = threading.RLock()
        self._links: dict[str, NodeLink] = {}
        self._rosters: dict[str, dict] = {}      # node addr -> roster record
        self._mesh: dict[str, dict] = {}         # node addr -> mesh record
        self._client_to_node: dict[str, str] = {}
        self._pending: dict[str, _Pending] = {}
        self._hooks: dict[str, Callable[[dict], None]] = {}
        self._metrics: dict[str, MetricsSnapshot] = {}
        self._merged: dict[str, MetricsSnapshot] = {}
        self._attacks: dict[str, dict] = {}
        self._attack_order: deque = deque(maxlen=200)
        #: (attack_id, client_id) -> ts of that client's last METRICS push,
        #: so the sweeper can find participants that died mid-attack.
        self._client_last_seen: dict[tuple[str, str], float] = {}
        self._log_ring: deque = deque(maxlen=LOG_RING_SIZE)
        self._subscribers: list[queue.Queue] = []
        self._loop: Optional[Any] = None    # uvicorn loop, for async SSE fans
        self._async_subs: list[tuple] = []  # (loop, asyncio.Queue) pairs
        self._stop = threading.Event()
        self._sweeper: Optional[threading.Thread] = None

    # -- lifecycle ---------------------------------------------------------- #
    def start(self) -> None:
        for addr in node_hosts(self.config):
            self.connect_node(addr)
        self._sweeper = threading.Thread(
            target=self._sweep_loop, name="controller-sweeper", daemon=True
        )
        self._sweeper.start()
        self.log("info", f"controller {self.controller_id} up "
                         f"(nodes: {', '.join(node_hosts(self.config)) or 'none'})")

    def stop(self) -> None:
        self._stop.set()
        with self._lock:
            links = list(self._links.values())
        for link in links:
            link.stop()
        for link in links:
            if link._thread is not None:
                link._thread.join(timeout=3)
        if self._sweeper is not None:
            self._sweeper.join(timeout=2)
        self.log("info", "controller shutting down")

    def connect_node(self, addr: str) -> NodeLink:
        """Add (or restart) a node link. Idempotent per address."""
        addr = addr.strip()
        with self._lock:
            link = self._links.get(addr)
            if link is not None:
                return link
            link = NodeLink(self, addr)
            self._links[addr] = link
        link.start()
        return link

    def _sweep_loop(self) -> None:
        while not self._stop.is_set():
            self._stop.wait(SWEEP_INTERVAL_S)
            now = time.time()
            with self._lock:
                expired = [mid for mid, p in self._pending.items()
                           if now > p.deadline]
                for mid in expired:
                    pend = self._pending.pop(mid)
                    pend.event.set()  # unblock waiters; result stays None
                    self._hooks.pop(mid, None)
                # Stale attacks: a participant that streamed nothing for
                # STALE_ATTACK_S died mid-attack (node loss, client crash).
                # Mark it "lost" so the ledger does not lie forever.
                lost: list[tuple[str, dict]] = []
                for aid, att in self._attacks.items():
                    if att.get("status") != "running":
                        continue
                    per = att.get("per_client") or {}
                    for cid, st in list(per.items()):
                        if st != "running":
                            continue
                        seen = self._client_last_seen.get(
                            (aid, cid), att.get("started", 0.0))
                        if now - seen > STALE_ATTACK_S:
                            per[cid] = "lost"
                            att.setdefault("client_errors", {})[cid] = (
                                f"no metrics for {STALE_ATTACK_S:.0f}s "
                                "(node link lost mid-attack)")
                    if any(s == "running" for s in per.values()):
                        continue
                    att["status"] = "lost"
                    att["ended"] = now
                    lost.append((aid, att))
            for aid, att in lost:
                who = ", ".join(
                    c for c, s in (att.get("per_client") or {}).items()
                    if s == "lost") or "?"
                self.log("warning",
                         f"attack {aid}: no metrics for {STALE_ATTACK_S:.0f}s "
                         f"— participant(s) {who} marked lost")
                self._emit("attacks", self.attacks())

    # -- logging + events ----------------------------------------------------- #
    def log(self, level: str, msg: str) -> None:
        entry = {"ts": time.time(), "level": level, "msg": msg}
        self._log_ring.append(entry)
        getattr(self.log_, level.lower(), self.log_.info)(msg)
        self._emit("log", entry)

    def log_ring(self, last: int = 50) -> list[dict]:
        with self._lock:
            return list(self._log_ring)[-last:]

    def clear_logs(self) -> int:
        """Empty the journal; the confirming entry below is what remains."""
        with self._lock:
            n = len(self._log_ring)
            self._log_ring.clear()
        self.log("info", f"journal cleared ({n} entries dropped)")
        return n

    def stop_all(self) -> int:
        """Stop every running attack; returns how many were told to stop."""
        with self._lock:
            running = [a["attack_id"] for a in self._attacks.values()
                       if a.get("status") == "running"]
        for attack_id in running:
            try:
                self.stop_attack(attack_id)
            except ControllerError:
                pass  # vanished between snapshot and stop
        if running:
            self.log("info", f"stop-all → {len(running)} attack(s)")
        return len(running)

    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=EVENT_QUEUE_SIZE)
        with self._lock:
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self._lock:
            try:
                self._subscribers.remove(q)
            except ValueError:
                pass

    # -- async (dashboard SSE) subscriptions ---------------------------------- #
    def bind_loop(self, loop) -> None:
        self._loop = loop

    def subscribe_async(self, q) -> None:
        with self._lock:
            self._async_subs.append((self._loop, q))

    def unsubscribe_async(self, q) -> None:
        with self._lock:
            self._async_subs = [p for p in self._async_subs if p[1] is not q]

    @staticmethod
    def _aput(q, item) -> None:
        try:
            q.put_nowait(item)
        except asyncio.QueueFull:
            try:  # drop the oldest to make room (dashboard lags behind)
                q.get_nowait()
                q.put_nowait(item)
            except queue.Empty:
                pass

    def _emit(self, event: str, data: Any) -> None:
        item = {"event": event, "data": data}
        with self._lock:
            subs = list(self._subscribers)
            asubs = list(self._async_subs)
        for q in subs:
            try:
                q.put_nowait(item)
            except queue.Full:
                try:  # drop the oldest to make room (dashboard lags behind)
                    q.get_nowait()
                    q.put_nowait(item)
                except queue.Empty:
                    pass
        for loop, q in asubs:
            try:
                loop.call_soon_threadsafe(self._aput, q, item)
            except RuntimeError:
                pass

    # -- inbound dispatch ------------------------------------------------------ #
    def _dispatch(self, link: NodeLink, env: dict) -> None:
        if not isinstance(env, dict):
            return  # non-dict frame: nothing to route
        try:
            t = mtype(env)
        except (KeyError, ValueError):
            return
        body = body_of(env)
        if not isinstance(body, dict):
            body = {}  # handlers index the body; coerce non-dicts
        if t == MsgType.ROSTER:
            self._handle_roster(link, body)
        elif t == MsgType.MESH:
            self._handle_mesh(link, body)
        elif t == MsgType.RESPONSE:
            self._handle_response(env, body)
        elif t == MsgType.METRICS:
            self._handle_metrics(body)
        elif t == MsgType.ERROR:
            aid = body.get("attack_id")
            suffix = f" (attack {aid})" if aid else ""
            self.log("error",
                     f"node {link.addr} error: {body.get('message', '?')}"
                     f"{suffix}")
        elif t == MsgType.PING:
            try:
                link.send(envelope(MsgType.PONG, {}))
            except (OSError, ControllerError):
                pass

    def _handle_roster(self, link: NodeLink, body: dict) -> None:
        node_id = body.get("node_id") or link.addr
        clients = body.get("clients") or []
        with self._lock:
            link.node_id = node_id
            self._rosters[link.addr] = {
                "node_id": node_id, "clients": clients, "ts": time.time(),
            }
            self._rebuild_client_map()
        self._emit("topology", self.topology())

    def _handle_mesh(self, link: NodeLink, body: dict) -> None:
        node_id = body.get("node_id") or link.addr
        peers = body.get("peers") or []
        # Peer keys can name the same node under another host form (LAN
        # report addr vs the 127.0.0.1 addr we dial); the topology view
        # matches edges by addr, so canonicalise onto known link addrs —
        # exact match first, then same-port only when EXACTLY ONE link
        # has that port. Same port alone is not evidence of "same node":
        # every node defaults to the same port, and the old port-dict
        # collapsed (and mis-mapped) every same-port peer onto whichever
        # link iterated last.
        known = set(self._links)
        by_port: dict[str, list[str]] = {}
        for a in known:
            by_port.setdefault(a.rsplit(":", 1)[-1], []).append(a)

        def _canon(a: str) -> str:
            if a in known:
                return a
            cands = by_port.get(a.rsplit(":", 1)[-1], [])
            return cands[0] if len(cands) == 1 else a

        peers = [_canon(a) for a in peers]
        mesh_clients = body.get("clients") or []
        link.peers = list(peers)
        link.load = float(body.get("load", 0.0) or 0.0)
        with self._lock:
            self._mesh[link.addr] = {
                "node_id": node_id, "peers": list(peers),
                "clients": mesh_clients,
                "load": link.load, "ts": body.get("ts", time.time()),
            }
            # Mesh gossip also teaches us where clients live (failover map);
            # prefer it only for clients we don't have in a direct roster.
            for c in mesh_clients:
                cid = c.get("client_id")
                mid = c.get("node_id")
                if cid and mid and cid not in self._client_to_node:
                    addr = self._addr_for_node_id(mid)
                    if addr:
                        self._client_to_node[cid] = addr
        self._emit("topology", self.topology())

    def _addr_for_node_id(self, node_id: str) -> Optional[str]:
        for addr, link in self._links.items():
            if link.node_id == node_id:
                return addr
        return None

    def _rebuild_client_map(self) -> None:
        self._client_to_node = {}
        for addr, rec in self._rosters.items():
            for c in rec.get("clients", []):
                cid = c.get("client_id")
                if cid:
                    self._client_to_node[cid] = addr

    def _handle_response(self, env: dict, body: dict) -> None:
        msg_id = env.get("id")
        attack_id = body.get("attack_id")
        with self._lock:
            # NB: get, not pop — the entry must survive for waiters that look
            # it up *after* the response arrived (pop-on-answer lost the ack
            # to the race). The sweep reaps entries nobody waited for.
            pend = self._pending.get(msg_id) if msg_id else None
            hook = self._hooks.pop(msg_id, None) if msg_id else None
            att = self._attacks.get(attack_id) if attack_id else None
            if att is not None:
                per = att.setdefault("per_client", {})
                cid = body.get("client_id") or ""
                if cid not in per:
                    # relayed/legacy responses may omit client_id — attribute
                    # the answer to a participant still awaiting one
                    cid = next((c for c, s in per.items() if s == "running"),
                               next(iter(per), ""))
                if cid:
                    per[cid] = body.get("status", "ok")
                    why = body.get("error") or ""
                    if not why and per[cid] == "error":
                        r0 = body.get("result") or {}
                        why = (f"{r0.get('error', 0)} errors / "
                               f"{r0.get('timeout', 0)} timeouts, "
                               f"{r0.get('ok', 0)} ok"
                               if r0 else "no successful requests")
                    if why:
                        att.setdefault("client_errors", {})[cid] = why
                att["ended"] = time.time()
                result = body.get("result") or {}
                if isinstance(result, dict):
                    prev_r = att.get("result")
                    att["result"] = (
                        _merge_attack_results(prev_r, result,
                                              self.merge_policy)
                        if isinstance(prev_r, dict) else result
                    )
                if per and any(s == "running" for s in per.values()):
                    att["status"] = "running"   # fan-out: others still running
                elif any(s == "error" for s in per.values()):
                    att["status"] = "error"      # one bad participant wins
                elif any(s == "stopped" for s in per.values()):
                    att["status"] = "stopped"
                else:
                    att["status"] = body.get("status", "ok")
        if pend is not None:
            pend.result = body
            pend.event.set()
        if hook is not None:
            try:
                hook(body)
            except Exception as exc:
                self.log("error", f"response hook failed: {exc}")
        if attack_id:
            # fires for every participant response, hooked or not: a
            # naturally finishing attack must still emit + journal
            self._emit("attacks", self.attacks())
            if body.get("status") == "error":
                res = body.get("result") or {}
                why = body.get("error") or (
                    f"{res.get('error', 0)} errors / "
                    f"{res.get('timeout', 0)} timeouts, {res.get('ok', 0)} ok"
                    if res else "no successful requests")
                self.log("error", f"attack {attack_id} errored: {why}")
            else:
                self.log("info", f"attack {attack_id} "
                                 f"{body.get('status', 'ok')}")

    def _handle_metrics(self, body: dict) -> None:
        try:
            snap = MetricsSnapshot.from_dict(body)
        except Exception as exc:
            self.log("error", f"bad metrics snapshot: {exc}")
            return
        if not snap.attack_id:
            return
        cid = str(body.get("client_id") or "")
        with self._lock:
            prev = self._merged.get(snap.attack_id)
            self._metrics[(snap.attack_id, cid)] = snap
            if cid:
                self._client_last_seen[(snap.attack_id, cid)] = time.time()
            att = self._attacks.get(snap.attack_id)
            if att is not None and att.get("status") == "running":
                att["last_seen"] = time.time()
            if prev is None and snap.attack_id not in self._attacks:
                self._attacks[snap.attack_id] = {
                    "attack_id": snap.attack_id,
                    "client": cid,
                    "clients": [cid] if cid else [],
                    "method": snap.method,
                    "target": snap.target,
                    "started": snap.started_ts or time.time(),
                    "status": "running",
                    "ended": None,
                    "per_client": {cid: "running"} if cid else {},
                    "client_errors": {},
                }
                self._attack_order.append(snap.attack_id)
                self._prune_attacks()
            merged = self._merge_snaps(
                snap.attack_id, self._snaps_of(snap.attack_id))
            self._merged[snap.attack_id] = merged
        self._emit("metrics", merged.to_dict())
        if self.store is not None:
            try:
                self.store.rollup(merged, prev)
            except Exception as exc:
                self.log("error", f"rollup failed: {exc}")

    def _snaps_of(self, attack_id: str) -> list[MetricsSnapshot]:
        """Every client's latest snapshot for *attack_id* (caller holds lock)."""
        return [s for (aid, _cid), s in self._metrics.items()
                if aid == attack_id]

    def _merge_snaps(self, attack_id: str,
                     snaps: list[MetricsSnapshot]) -> MetricsSnapshot:
        """Fold the per-client snapshots of one attack into a fleet view.

        Counters, gauges and rates sum across clients; latency percentiles
        approximate: mean/p50 are sample-weighted averages; p95/p99 follow
        ``self.merge_policy`` (controller.toml ``[fleet] merge``) — worst
        (default) or sample-weighted mean; max always takes the worst.
        """
        if not snaps:
            return MetricsSnapshot(attack_id=attack_id)
        base = snaps[0]
        merged = MetricsSnapshot(
            attack_id=attack_id,
            method=base.method,
            target=base.target,
            started_ts=min((s.started_ts for s in snaps if s.started_ts),
                           default=base.started_ts),
        )
        for field in ("sent", "ok", "error", "timeout", "shed", "bytes_in",
                      "bytes_out", "inflight", "queue_depth", "concurrency"):
            setattr(merged, field,
                    sum(getattr(s, field, 0) or 0 for s in snaps))
        merged.rate_rps = sum(s.rate_rps or 0.0 for s in snaps)
        count = sum(s.latency.count for s in snaps)
        if count:
            def weighted(key: str) -> float:
                return sum((getattr(s.latency, key) * s.latency.count) / count
                           for s in snaps)
            if self.merge_policy == "mean":
                p95, p99 = weighted("p95"), weighted("p99")
            else:
                p95 = max(s.latency.p95 for s in snaps)
                p99 = max(s.latency.p99 for s in snaps)
            merged.latency = LatencySummary(
                count=count,
                mean=round(weighted("mean"), 3),
                p50=round(weighted("p50"), 3),
                p95=round(p95, 3),
                p99=round(p99, 3),
                max=round(max(s.latency.max for s in snaps), 3),
            )
        return merged

    # -- outbound --------------------------------------------------------------- #
    def _route(self, target_client: str) -> NodeLink:
        with self._lock:
            addr = self._client_to_node.get(target_client)
            link = self._links.get(addr) if addr else None
            if link is not None and link.alive:
                return link
            for l in self._links.values():
                if l.alive:
                    return l  # any node can relay via mesh
        raise ControllerError(
            f"no live node connection for client {target_client!r}"
        )

    def attack_targets(self, client: str) -> list[str]:
        """Clients an attack fans out to — ``all``/``*``/``""`` = whole fleet."""
        with self._lock:
            if client in ("", "all", "*"):
                return sorted(self._client_to_node)
            return [client]

    def send_command(self, target_client: str, kind: str, *,
                     attack_id: Optional[str] = None,
                     method: Optional[str] = None,
                     url: Optional[str] = None,
                     duration: Optional[int] = None,
                     concurrency: Optional[int] = None,
                     rate: Optional[float] = None,
                     cmd: Optional[str] = None,
                     payload: Optional[str] = None,
                     args: Optional[dict] = None,
                     options: Optional[dict] = None,
                     on_response: Optional[Callable[[dict], None]] = None,
                     ) -> str:
        """Send a COMMAND to the node serving *target_client*.

        Returns the envelope id (correlates the RESPONSE). For ``kind=
        "attack"`` the attack_id defaults to the envelope id. ``options``
        is the engine-side attack dict (burst/hold_ms/size/… — the worker
        passes it to AttackSpec; the shell grammar does not expose it, the
        API does). ``on_response`` is invoked (with the RESPONSE body)
        when the client answers.

        ``target_client`` of ``all``/``*``/``""`` fans an attack out to every
        client in the roster: one shared attack_id, one COMMAND per client,
        metrics merged into a fleet view (see :meth:`_merge_snaps`).
        """
        msg_id = f"cmd-{uuid.uuid4().hex[:12]}"
        body: dict = {"kind": kind}
        if attack_id is not None:
            body["attack_id"] = attack_id
        if kind == "attack":
            aid = attack_id or msg_id
            body["attack_id"] = aid
            body["method"] = method or "GET"
            body["url"] = url or ""
            body["duration"] = int(duration or 30)
            body["concurrency"] = int(concurrency or 100)
            body["rate"] = float(rate or 0)
            if options:
                body["options"] = options
            targets = self.attack_targets(target_client)
            if not targets:
                raise ControllerError("no clients connected to run the attack")
            with self._lock:
                self._attacks[aid] = {
                    "attack_id": aid,
                    "client": ", ".join(targets),
                    "clients": list(targets),
                    "method": body["method"],
                    "target": body["url"],
                    "started": time.time(),
                    "status": "running",
                    "ended": None,
                    "per_client": {t: "running" for t in targets},
                    "client_errors": {},
                }
                self._attack_order.append(aid)
                self._prune_attacks()
        elif kind == "stop" and attack_id is None:
            raise ControllerError("stop needs an attack_id")
        if cmd is not None:
            body["cmd"] = cmd
        if payload is not None:
            body["payload"] = payload
        if args:
            body["args"] = args

        if kind == "attack":
            # Ad-hoc attacks (no caller-supplied attack_id) land in the runs
            # ledger too; campaign firings pre-create their own run row.
            record_run = (self.store is not None and attack_id is None)
            user_hook = on_response
            if record_run:
                self.store.add_run(
                    aid, client_id=target_client, method=body["method"],
                    url=body["url"], duration=body["duration"],
                    concurrency=body["concurrency"], rate=body["rate"],
                    started_ts=time.time(),
                )

                def _end_run(body_: dict, _aid: str = aid) -> None:
                    try:
                        self.store.end_run(_aid, body_.get("status", "ok"),
                                           body_.get("result"))
                    except Exception:
                        pass
                    if user_hook is not None:
                        user_hook(body_)

                on_response = _end_run
            for i, t in enumerate(targets):
                mid = msg_id if i == 0 else f"cmd-{uuid.uuid4().hex[:12]}"
                body["target_client"] = t
                try:
                    link = self._route(t)
                    with self._lock:
                        self._pending[mid] = _Pending(
                            time.time() + PENDING_TIMEOUT_S)
                        if on_response is not None:
                            self._hooks[mid] = on_response
                    link.send(envelope(MsgType.COMMAND, dict(body), mid))
                    self.log("debug", f"attack {aid} → {t} via {link.addr} "
                                      f"(id {mid})")
                except (ControllerError, OSError) as exc:
                    # One dead link must not abort the whole fan-out: mark
                    # this participant unreachable and keep going.
                    with self._lock:
                        att = self._attacks.get(aid)
                        if att is not None:
                            att.setdefault("per_client", {})[t] = "unreachable"
                            att.setdefault("client_errors", {})[t] = (
                                str(exc) or "unreachable")
                    self.log("warning", f"attack {aid} → {t}: {exc}")
            with self._lock:
                att = self._attacks.get(aid)
                sent_ok = bool(att) and any(
                    s == "running" for s in (att.get("per_client") or {}).values())
            if not sent_ok:
                if att is not None:
                    att["status"] = "error"
                    att["ended"] = time.time()
                if record_run:
                    try:
                        self.store.end_run(aid, "error",
                                           {"error": "no client reachable"})
                    except Exception:
                        pass
                self._emit("attacks", self.attacks())
                raise ControllerError(
                    f"no live node connection for attack {aid} "
                    f"({', '.join(targets)})")
            self._emit("attacks", self.attacks())
            return msg_id

        body["target_client"] = target_client
        link = self._route(target_client)
        with self._lock:
            self._pending[msg_id] = _Pending(time.time() + PENDING_TIMEOUT_S)
            if on_response is not None:
                self._hooks[msg_id] = on_response
        link.send(envelope(MsgType.COMMAND, body, msg_id))
        self.log("debug" if kind == "ping" else "info",
                 f"{kind} → {target_client} via {link.addr} (id {msg_id})")
        self._emit("attacks", self.attacks())
        return msg_id

    def stop_attack(self, attack_id: str) -> str:
        """Send ``stop`` to every client running *attack_id*; returns the first
        correlating envelope id."""
        with self._lock:
            att = self._attacks.get(attack_id)
            if att is None:
                raise ControllerError(f"unknown attack {attack_id!r}")
            clients = list(att.get("clients") or [])
            if not clients:
                clients = [c for c in (att.get("client") or "").split(",")
                           if c and c != "all"]
            if not clients:
                clients = sorted(self._client_to_node)
        # Per-client resilience: one unreachable participant must not abort
        # the stop for the rest.
        ids: list[str] = []
        for c in clients:
            try:
                ids.append(self.send_command(c, "stop", attack_id=attack_id))
            except (ControllerError, OSError) as exc:
                self.log("warning", f"stop {attack_id} → {c}: {exc}")
        return ids[0] if ids else ""

    def wait(self, msg_id: str, timeout: float = 30.0) -> Optional[dict]:
        """Block until the RESPONSE for *msg_id* arrives (or timeout)."""
        with self._lock:
            pend = self._pending.get(msg_id)
        if pend is None:
            return None
        if pend.event.wait(timeout):
            return pend.result
        return None

    # -- views (shell + api) ------------------------------------------------------ #
    def nodes(self) -> list[dict]:
        with self._lock:
            out = []
            for addr, link in self._links.items():
                rec = self._rosters.get(addr, {})
                mesh = self._mesh.get(addr, {})
                out.append({
                    "addr": addr,
                    "node_id": link.node_id,
                    "connected": link.alive,
                    "since": link.connected_since if link.alive else None,
                    "client_count": len(rec.get("clients", [])),
                    "peers": mesh.get("peers", link.peers),
                    "load": mesh.get("load", 0.0),
                })
        return out

    def clients(self) -> list[dict]:
        with self._lock:
            out = []
            for cid, addr in sorted(self._client_to_node.items()):
                link = self._links.get(addr)
                rec = self._rosters.get(addr, {})
                detail = {}
                for c in rec.get("clients", []):
                    if c.get("client_id") == cid:
                        detail = c
                        break
                out.append({
                    "client_id": cid,
                    "node_id": link.node_id if link else "?",
                    "node_addr": addr,
                    "addr": detail.get("addr", ""),
                    "since": detail.get("since", 0.0),
                    "load": detail.get("load", 0.0),
                })
        return out

    def topology(self) -> dict:
        return {
            "controller_id": self.controller_id,
            "nodes": self.nodes(),
            "clients": self.clients(),
            "mesh": {
                addr: {"peers": m.get("peers", []), "load": m.get("load", 0.0)}
                for addr, m in self._mesh.items()
            },
            "ts": time.time(),
        }

    def attacks(self) -> list[dict]:
        with self._lock:
            out = sorted(
                self._attacks.values(),
                key=lambda a: a.get("started", 0.0),
                reverse=True,
            )
            return [dict(a) for a in out]

    def clear_attacks(self, keep_running: bool = True) -> int:
        """Drop attacks from the in-memory ledger — finished ones by
        default — so the console's attack ledger stays readable during a
        long campaign. Returns how many were cleared."""
        with self._lock:
            drop = [aid for aid, a in self._attacks.items()
                    if not (keep_running and a.get("status") == "running")]
            drop_set = set(drop)
            for aid in drop:
                self._attacks.pop(aid, None)
                self._merged.pop(aid, None)
            self._metrics = {k: v for k, v in self._metrics.items()
                             if k[0] not in drop_set}
            self._client_last_seen = {
                k: v for k, v in self._client_last_seen.items()
                if k[0] not in drop_set
            }
        if drop:
            self._emit("attacks", self.attacks())
        return len(drop)

    def _prune_attacks(self) -> None:
        """Keep the ledger bounded: newest ATTACK_KEEP attacks only."""
        keep = set(list(self._attack_order)[-ATTACK_KEEP:])
        for aid in [a for a in self._attacks if a not in keep]:
            self._attacks.pop(aid, None)
            self._merged.pop(aid, None)
            self._metrics = {k: v for k, v in self._metrics.items()
                             if k[0] in keep}
            self._client_last_seen = {
                k: v for k, v in self._client_last_seen.items() if k[0] in keep
            }

    def metrics(self, attack_id: Optional[str] = None) -> dict:
        with self._lock:
            if attack_id is not None:
                merged = self._merged.get(attack_id)
                return merged.to_dict() if merged else {}
            return {aid: m.to_dict() for aid, m in self._merged.items()}

    def summary(self) -> dict:
        nodes = self.nodes()
        return {
            "controller_id": self.controller_id,
            "nodes_total": len(nodes),
            "nodes_connected": sum(1 for m in nodes if m["connected"]),
            "clients": len(self.clients()),
            "attacks_active": sum(
                1 for a in self.attacks() if a.get("status") == "running"
            ),
        }
