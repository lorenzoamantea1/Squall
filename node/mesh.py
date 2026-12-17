"""Squall node — mesh gossip.

Owns everything node↔node:

* **Peer connections** — configured ``[mesh] peers`` plus peers *learned*
  from gossip. Outbound dials are made from this module's thread with
  ``core.handshake(..., role="node", initiator=True)``; inbound node
  connections are handed over by :class:`node.server.NodeServer`.
* **Gossip** — every ``[gossip] interval_s`` each peer gets a ``MESH``
  envelope::

      {"node_id": ..., "addr": <dialable addr>, "peers": [...],
       "clients": [{"client_id": ..., "node_id": ...}, ...],
       "load": ..., "ts": ...}

  Merging is flood-with-dedup: the full known peer set and client map are
  sent each round; on receipt, unknown peers are merged (and dialled) and
  client entries are overwritten only when at least as fresh (``ts``).
  A peer's ``addr`` field canonicalises inbound connections (which arrive
  on an ephemeral port) to the address peers should actually dial.
* **Routing knowledge** — ``client_id -> node_id -> host:port`` for relay
  (:meth:`Mesh.peer_for_client`, :meth:`Mesh.relay_command`).
* **Self-healing** — dead peers are retried with exponential backoff +
  jitter; clients orphaned by a dead peer are remembered so the next client
  to register on this node gets a ``REDIRECT`` to a survivor
  (:meth:`Mesh.take_orphan` + :meth:`Mesh.pick_failover_peer`); *learned*
  peers that stay gone long enough are dropped.

Threading: one background thread (gossip + reconnect + sweep ticks). All
mutable state is guarded by an ``RLock``. This module never takes the
server's lock while the server holds it across a mesh call, so the
mesh->server and server->mesh lock orders cannot deadlock.
"""
from __future__ import annotations

import random
import socket
import threading
import time
from dataclasses import dataclass, field
from typing import Optional

from core import (
    EphemeralKey,
    HandshakeError,
    MsgType,
    envelope,
    handshake,
    get_logger,
    split_host_port,
)

#: Reconnect backoff for a dead peer.
_RECONNECT_BASE_S = 2.0
_RECONNECT_CAP_S = 60.0
#: A *learned* peer that stays gone this long (and fails often) is dropped.
_LEARNED_DROP_AFTER_S = 300.0
_LEARNED_DROP_FAILS = 8


def _as_float(v, default: float = 0.0) -> float:
    try:
        return float(v)
    except (TypeError, ValueError):
        return default


@dataclass
class Peer:
    """One remote node, addressed by ``host:port``.

    ``addr`` is the first-seen address (for inbound conns that is the
    remote's *ephemeral* port); ``canonical`` is the dialable address the
    peer reported in gossip. :attr:`dial_addr` prefers canonical.
    ``conns`` holds :class:`node.server.ConnHandle`s — the first *alive*
    one wins for gossip/relay (either direction works).
    """

    addr: str
    learned: bool = False                    # learned from gossip vs configured
    node_id: Optional[str] = None
    conns: list = field(default_factory=list)
    canonical: Optional[str] = None
    failures: int = 0
    next_try: float = 0.0
    created: float = field(default_factory=time.time)
    last_gossip: float = 0.0
    name_clashed: bool = False               # peer shares our [identity] name

    @property
    def dial_addr(self) -> str:
        return self.canonical or self.addr

    def alive_conn(self):
        for h in self.conns:
            if h.alive:
                return h
        return None

    @property
    def alive(self) -> bool:
        return self.alive_conn() is not None


class Mesh:
    """Node↔node gossip, relay routing and failover knowledge."""

    def __init__(self, *, server, identity, cfg: dict, logger=None):
        self.server = server
        self.identity = identity
        self.name = server.name
        self.log = logger or get_logger("node.mesh")

        gc = cfg.get("gossip") or {}
        self.gossip_interval = max(0.5, _as_float(gc.get("interval_s", 10), 10.0))

        self._configured: set[str] = set()
        self._peers: dict[str, Peer] = {}
        for p in (cfg.get("mesh") or {}).get("peers") or []:
            addr = str(p).strip()
            if addr and addr not in self._peers:
                self._configured.add(addr)
                self._peers[addr] = Peer(addr=addr, learned=False)

        self._learned: dict[str, dict] = {}   # client_id -> {node_id, addr, ts}
        self._orphans: set[str] = set()       # clients orphaned by a dead peer
        self._node_addr: dict[str, str] = {}  # node_id -> canonical addr

        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._next_gossip = 0.0
        self._next_sweep = 5.0

    # -- lifecycle ----------------------------------------------------------- #
    def start(self) -> None:
        self._next_gossip = 0.0  # gossip immediately on start
        self._thread = threading.Thread(target=self._loop, daemon=True,
                                        name="node-mesh")
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        t, self._thread = self._thread, None
        if t is not None:
            t.join(timeout=2.0)

    def _loop(self) -> None:
        while not self._stop.is_set():
            now = time.time()
            try:
                self._tick(now)
            except Exception:
                self.log.exception("mesh tick failed")
            if now >= self._next_gossip:
                try:
                    self._gossip_round()
                except Exception:
                    self.log.exception("mesh gossip failed")
                self._next_gossip = time.time() + self.gossip_interval
            if now >= self._next_sweep:
                try:
                    self._sweep(now)
                except Exception:
                    self.log.exception("mesh sweep failed")
                self._next_sweep = now + 5.0
            self._stop.wait(1.0)

    # -- public API (used by server / main) ----------------------------------- #
    def peer_for_client(self, client_id: str) -> Optional[str]:
        """``host:port`` of the peer node serving *client_id*, else None.

        None means "not on a remote peer" — either served locally or
        unknown. The server checks its local clients first.
        """
        # Snapshot the local set OUTSIDE the mesh lock: the server takes
        # these two locks in the opposite order (server -> mesh on cleanup),
        # so nesting them here would be a classic ABBA deadlock.
        local = self.server.local_client_ids()
        with self._lock:
            return self._addr_for_client(client_id, local)

    def known_clients(self) -> list[str]:
        """Every client_id this node knows about (local + learned)."""
        local = self.server.local_client_ids()
        with self._lock:
            return sorted(set(local) | set(self._learned))

    def peer_nodes(self) -> list[dict]:
        """Gossip summary of the mesh, for banners/status."""
        with self._lock:
            out = []
            for peer in self._peers.values():
                out.append({
                    "addr": peer.addr,
                    "dial": peer.dial_addr,
                    "node_id": peer.node_id or peer.dial_addr,
                    "alive": peer.alive,
                    "learned": peer.learned,
                    "clients": sum(1 for r in self._learned.values()
                                   if r["addr"] == peer.dial_addr),
                })
            return sorted(out, key=lambda d: d["addr"])

    def relay_command(self, env: dict, target_client: str) -> bool:
        """Send *env* over the peer connection serving *target_client*."""
        local = self.server.local_client_ids()
        with self._lock:
            addr = self._addr_for_client(target_client, local)
            if addr is None:
                return False
            peer = self._peers.get(addr)
            h = peer.alive_conn() if peer else None
        if h is None:
            return False
        return self.server.send_env(h, env)

    def take_orphan(self, client_id: str) -> bool:
        """Pop *client_id* from the orphan set (True if it was orphaned)."""
        with self._lock:
            if client_id in self._orphans:
                self._orphans.discard(client_id)
                return True
            return False

    def pick_failover_peer(self) -> Optional[str]:
        """Dialable addr of an alive peer serving the fewest known clients."""
        with self._lock:
            best: Optional[str] = None
            best_n: Optional[int] = None
            for peer in self._peers.values():
                if not peer.alive:
                    continue
                n = sum(1 for r in self._learned.values()
                        if r["addr"] == peer.dial_addr)
                if best is None or n < best_n:
                    best, best_n = peer.dial_addr, n
            return best

    # -- connection hand-off from the server ---------------------------------- #
    def on_inbound(self, h) -> None:
        """Register an inbound node-role connection (server already pumped)."""
        with self._lock:
            peer = self._peers.get(h.addr)
            if peer is None:
                peer = self._add_peer(h.addr, learned=h.addr not in self._configured)
                self.log.info(f"mesh peer {h.addr} connected (inbound)")
            if h not in peer.conns:
                peer.conns.append(h)
            peer.failures = 0

    def on_gossip(self, h, body: dict) -> None:
        """Merge one received MESH body (flood-with-dedup)."""
        # Snapshot local clients BEFORE taking the mesh lock: _cleanup takes
        # the server lock and then calls into the mesh (server -> mesh order),
        # so nesting mesh -> server here would risk an ABBA deadlock.
        local = self.server.local_client_ids()
        with self._lock:
            peer = self._peer_of_handle(h)
            if peer is None:
                peer = self._add_peer(h.addr, learned=True)
            sender_id = str(body.get("node_id") or "")
            reported = str(body.get("addr") or "") or h.addr
            if not sender_id:
                sender_id = reported
            peer.node_id = sender_id
            peer.last_gossip = time.time()

            # The same node can be reachable under several keys: a
            # configured dial (127.0.0.1:port), a gossip-learned one, a LAN
            # report addr, an ephemeral inbound port. Before any of those
            # keys diverge, merge every peer entry already carrying the same
            # node_id into one peer so a physical pair never holds two
            # entries (which churned: each duplicate dialed, died, retried).
            if sender_id != self.name:
                twin = next((q for q in self._peers.values()
                             if q is not peer and q.node_id == sender_id),
                            None)
                if twin is not None:
                    self._merge_peer(peer, twin)
                    peer = twin

            # Canonicalise: inbound conns arrive on an ephemeral port; the
            # gossip "addr" field says where this node is really dialable.
            if (reported and reported != peer.dial_addr
                    and reported not in self.server.self_addrs):
                self._canonicalise(peer, reported)
            if sender_id != self.name and reported not in self.server.self_addrs:
                self._node_addr[sender_id] = reported

            if sender_id == self.name and not peer.name_clashed:
                # Two live nodes sharing our name: who-serves-what gossip is
                # ambiguous, but routing still works (clients tagged with our
                # name that we do NOT serve are attributed to the sender
                # below). Tell the operator once per peer.
                peer.name_clashed = True
                self.log.warning(
                    f"mesh peer {peer.dial_addr} also calls itself "
                    f"'{self.name}' — give one node a distinct "
                    f"[identity] name")

            # Merge the peer set (flood-with-dedup: new addrs get dialled).
            for pa in body.get("peers") or []:
                pa = str(pa).strip()
                if (pa and pa not in self.server.self_addrs
                        and pa != peer.dial_addr
                        # Dedup on the FULL addr (either form a peer may
                        # hold). The old port-only check dropped same-port
                        # third peers — with every node on the default
                        # port a gossiped peer was never dialled, and the
                        # triangle degenerated into a chain. Same-node
                        # other-host-form entries collapse via the
                        # node_id twin merge above once gossip names it.
                        and not any(q is not peer
                                    and (q.dial_addr == pa or q.addr == pa)
                                    for q in self._peers.values())):
                    self._add_peer(pa, learned=True)

            # Merge the client map — newer ts wins; our own clients always win.
            ts = _as_float(body.get("ts"))
            for entry in body.get("clients") or []:
                cid = str(entry.get("client_id") or "")
                mid = str(entry.get("node_id") or "")
                if not cid or not mid:
                    continue
                if mid == self.name:
                    if cid in local:
                        # It really is ours — drop any learned entry.
                        self._learned.pop(cid, None)
                        continue
                    # Name collision (two nodes share the default name): the
                    # SENDER serves this client it tags with our name.
                    # Attribute it to the sender, or the client would vanish
                    # from the map and every command for it would no-route.
                    mid = sender_id
                rec = self._learned.get(cid)
                if rec is None or ts >= rec["ts"]:
                    addr_of = (reported if mid == sender_id
                               else self._node_addr.get(mid, reported))
                    self._learned[cid] = {"node_id": mid, "addr": addr_of, "ts": ts}

    def on_peer_death(self, h) -> None:
        """A node-role connection died: schedule retry, orphan its clients."""
        with self._lock:
            peer = self._peer_of_handle(h)
            if peer is None:
                return
            try:
                peer.conns.remove(h)
            except ValueError:
                pass
            if peer.alive:
                return  # another conn to the same peer still lives
            self.log.warning(f"mesh peer {peer.dial_addr} lost "
                             f"(retry #{peer.failures + 1})")
            peer.failures += 1
            delay = min(_RECONNECT_BASE_S * (2 ** (peer.failures - 1)),
                        _RECONNECT_CAP_S)
            peer.next_try = time.time() + delay * (0.5 + random.random())
            # Clients this peer served have no other known home: remember
            # them so the next client to register here gets a REDIRECT.
            orphaned = [cid for cid, rec in self._learned.items()
                        if rec["addr"] in (peer.dial_addr, peer.addr)]
            for cid in orphaned:
                del self._learned[cid]
                self._orphans.add(cid)
            if orphaned:
                self.log.info(f"{len(orphaned)} client(s) orphaned by peer loss: "
                              + ", ".join(sorted(orphaned)))

    def on_relay_response(self, h, client_id: str) -> None:
        """Passive learning: a RESPONSE/METRICS for *client_id* just
        transited peer *h*, so *h* (or a node beyond it) serves it."""
        with self._lock:
            peer = self._peer_of_handle(h)
            if peer is None:
                return
            mid = peer.node_id
            if mid is None:
                return  # peer has not gossiped its name yet — nothing to pin
            # (mid == self.name means a name collision; the client that just
            # transited is still served by the peer, and peer.dial_addr is
            # what routing needs — keep it.)
            ts = time.time()
            rec = self._learned.get(client_id)
            if rec is None or ts >= rec["ts"]:
                self._learned[client_id] = {"node_id": mid,
                                            "addr": peer.dial_addr, "ts": ts}

    # -- internals ------------------------------------------------------------- #
    def _addr_for_client(self, cid: str, local: set) -> Optional[str]:
        """Caller holds ``_lock``; *local* is a pre-snapshot of the server's
        client ids. None = local or unknown."""
        if cid in local:
            return None
        rec = self._learned.get(cid)
        if rec is None:
            return None
        peer = self._peers.get(rec["addr"])
        if peer is None or not peer.alive:
            return None
        return rec["addr"]

    def _add_peer(self, addr: str, learned: bool) -> Peer:
        peer = self._peers.get(addr)
        if peer is not None:
            return peer
        peer = Peer(addr=addr, learned=learned)
        self._peers[addr] = peer
        if learned:
            self.log.debug(f"learned mesh peer {addr}")
        return peer

    def _peer_of_handle(self, h):
        for peer in self._peers.values():
            if h in peer.conns:
                return peer
        return None

    def _canonicalise(self, peer: Peer, addr: str) -> None:
        """Re-key *peer* under its canonical dialable address."""
        old = peer.dial_addr
        if old == addr:
            return
        other = self._peers.get(addr)
        if other is not None and other is not peer:
            # Merge the ephemeral-keyed peer into the canonical one.
            self._merge_peer(peer, other)
            target = other
        else:
            target = peer
        for k, v in list(self._peers.items()):
            if v is peer:
                del self._peers[k]
                break
        target.canonical = addr
        self._peers[addr] = target
        for rec in self._learned.values():
            if rec["addr"] == old:
                rec["addr"] = addr

    def _merge_peer(self, peer: Peer, target: Peer) -> None:
        """Move *peer*'s connections into *target* and drop *peer*'s entry.
        Used when two peer keys turn out to be the same node (gossip node_id
        match, or an ephemeral inbound key canonicalising onto a dial key)."""
        for c in peer.conns:
            if c not in target.conns:
                target.conns.append(c)
        peer.conns = []
        if peer.node_id and not target.node_id:
            target.node_id = peer.node_id
        if not peer.learned:
            target.learned = False
        for k, v in list(self._peers.items()):
            if v is peer:
                del self._peers[k]
                break

    def _try_connect(self, peer: Peer) -> None:
        addr = peer.dial_addr
        try:
            host, port = split_host_port(addr)
        except ValueError:
            host, port = None, None
        if not host or port is None:
            self.log.debug(f"bad peer address {addr!r}")
            return
        sock = None
        try:
            sock = socket.create_connection((host, port), timeout=4.0)
            conn, peer_id, peer_role = handshake(
                sock, self.identity, EphemeralKey(), "node",
                initiator=True, trust=self.server.trust, peername=addr,
                name=self.name, timeout=6,
            )
        except (OSError, HandshakeError, ValueError) as e:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
            self.log.debug(f"mesh dial {addr} failed: {e}")
            peer.failures += 1
            delay = min(_RECONNECT_BASE_S * (2 ** (peer.failures - 1)),
                        _RECONNECT_CAP_S)
            peer.next_try = time.time() + delay * (0.5 + random.random())
            return
        if peer_role != "node":
            self.log.warning(f"{addr} answered as {peer_role!r}, not 'node' — backing off")
            try:
                sock.close()
            except OSError:
                pass
            peer.failures += 1
            peer.next_try = time.time() + 5.0
            return
        h = self.server.adopt(conn, addr, "node", peer_id)
        with self._lock:
            if h is not None:
                if h not in peer.conns:  # adopt() may already have registered it
                    peer.conns.append(h)
                peer.failures = 0
                peer.next_try = 0.0
                # Fresh knowledge: gossip out ASAP.
                self._next_gossip = min(self._next_gossip, time.time())
        if h is not None:
            self.log.info(f"mesh peer {addr} connected")

    def _tick(self, now: float) -> None:
        with self._lock:
            peers = list(self._peers.values())
        for peer in peers:
            if peer.alive or now < peer.next_try:
                continue
            self._try_connect(peer)

    def _gossip_round(self) -> None:
        with self._lock:
            peers = sorted(self._peers.keys())
            clients = [{"client_id": cid, "node_id": self.name}
                       for cid in sorted(self.server.local_client_ids())]
            clients += [{"client_id": cid, "node_id": rec["node_id"]}
                        for cid, rec in sorted(self._learned.items())]
            targets = [p.alive_conn() for p in self._peers.values()]
            # Controllers follow the mesh too: they render its edges and
            # answer `peers` in the topology view, and they are the only
            # observer that sees the whole fleet.
            targets += [h for h in list(self.server._controllers) if h.alive]
        env = envelope(MsgType.MESH, {
            "node_id": self.name,
            "addr": self.server.report_addr,
            "peers": peers,
            "clients": clients,
            "load": self.server.local_load(),
            "ts": time.time(),
        })
        for h in targets:
            if h is not None:
                self.server.send_env(h, env)

    def _sweep(self, now: float) -> None:
        """Drop *learned* peers that stayed gone for good."""
        with self._lock:
            for peer in list(self._peers.values()):
                if (peer.learned and not peer.alive
                        and peer.failures >= _LEARNED_DROP_FAILS
                        and now - peer.created > _LEARNED_DROP_AFTER_S):
                    self._remove_peer(peer)

    def _remove_peer(self, peer: Peer) -> None:
        self.log.info(f"dropping learned peer {peer.dial_addr} (gone too long)")
        for h in list(peer.conns):
            h.alive = False
            try:
                h.conn.close()
            except OSError:
                pass
        for k, v in list(self._peers.items()):
            if v is peer:
                del self._peers[k]
                break
        for cid in [cid for cid, rec in self._learned.items()
                    if rec["addr"] == peer.dial_addr]:
            del self._learned[cid]
            self._orphans.add(cid)
        self._node_addr = {k: v for k, v in self._node_addr.items()
                           if v != peer.dial_addr}
