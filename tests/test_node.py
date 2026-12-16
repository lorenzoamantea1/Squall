#!/usr/bin/env python3
"""Throwaway integration test for the Squall node.

Run:  python3 squall/tests/test_node.py

Boots three nodes on private ports (8547/8548/8549), connects fake clients
and a fake controller via core.handshake, and checks:

  1. mesh forms (m2/m3 dial m1; peers visible),
  2. client registration (COMMAND kind=register) is acked + appears in ROSTER
     pushed to the controller,
  3. controller COMMAND -> local client -> RESPONSE flows back with envelope id,
  4. broadcast COMMAND (no target) reaches the client,
  5. relay: controller on m1 -> COMMAND for a client on m2 -> delivered; RESPONSE
     and METRICS travel back along the mesh path to the controller,
  6. no-route ERROR for an unknown client,
  7. failover: kill m2; its client is orphaned; when that client re-registers
     on m1 it gets a REDIRECT to a surviving peer (m3).
"""
from __future__ import annotations

import pathlib
import socket
import sys
import threading
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from core import (  # noqa: E402
    EphemeralKey,
    IdentityKey,
    MsgType,
    body_of,
    envelope,
    handshake,
    mtype,
)
from node.server import NodeServer  # noqa: E402

M1, M2, M3 = 8547, 8548, 8549


def cfg(port: int, name: str, peers=()) -> dict:
    return {
        "identity": {"name": name},
        "server": {"host": "127.0.0.1", "port": port},
        "mesh": {"peers": list(peers)},
        "gossip": {"interval_s": 1.0},
        "keepalive": {"interval_s": 2.0, "timeout_s": 10.0},
        "roster": {"interval_s": 1.0},
    }


class FakePeer:
    """A fake controller or client: core.handshake in, envelopes into an inbox."""

    def __init__(self, role: str):
        self.role = role
        self.identity = IdentityKey()
        self.inbox: list[dict] = []
        self.cond = threading.Condition()
        self.conn = None
        self._stop = threading.Event()

    def connect(self, port: int) -> "FakePeer":
        sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.conn, self.peer_id, self.peer_role = handshake(
            sock, self.identity, EphemeralKey(), self.role,
            initiator=True, trust=None,
        )
        assert self.peer_role == "node", f"expected node, got {self.peer_role}"
        threading.Thread(target=self._loop, daemon=True,
                         name=f"fake-{self.role}").start()
        return self

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                env = self.conn.recv()
            except OSError:
                break
            if env is None:
                break
            with self.cond:
                self.inbox.append(env)
                self.cond.notify_all()

    def send(self, env: dict) -> None:
        self.conn.send(env)

    def wait(self, pred, timeout: float = 8.0) -> bool:
        end = time.time() + timeout
        while time.time() < end:
            with self.cond:
                if any(pred(e) for e in self.inbox):
                    return True
                self.cond.wait(0.05)
        return False

    def close(self) -> None:
        self._stop.set()
        try:
            self.conn.close()
        except OSError:
            pass


def eventually(fn, timeout: float = 8.0, interval: float = 0.1) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        if fn():
            return True
        time.sleep(interval)
    return False


FAILS = 0


def check(name: str, cond: bool) -> None:
    global FAILS
    print(f"  {'PASS' if cond else 'FAIL'}  {name}", flush=True)
    if not cond:
        FAILS += 1


def main() -> int:
    print("== squall node integration test ==", flush=True)

    m1 = NodeServer(identity=IdentityKey(), cfg=cfg(M1, "node-1"))
    m1.start()
    time.sleep(0.2)
    m3 = NodeServer(identity=IdentityKey(), cfg=cfg(M3, "node-3", ["127.0.0.1:8547"]))
    m3.start()
    m2 = NodeServer(identity=IdentityKey(), cfg=cfg(M2, "node-2", ["127.0.0.1:8547"]))
    m2.start()

    try:
        # -- 1. mesh forms -------------------------------------------------- #
        check("mesh: m1 sees m2 and m3 alive",
              eventually(lambda: sum(1 for p in m1.mesh.peer_nodes()
                                     if p["alive"]) >= 2))

        # -- 2. client registration + ROSTER ----------------------------------- #
        client_a = FakePeer("client").connect(M1)
        controller_1 = FakePeer("controller").connect(M1)
        client_a.send(envelope(MsgType.COMMAND,
                             {"kind": "register", "client_id": "client-a"}))
        check("client-a registration is acked",
              client_a.wait(lambda e: mtype(e) == MsgType.RESPONSE
                          and body_of(e).get("status") == "ok"
                          and body_of(e).get("client_id") == "client-a"))
        check("ROSTER reaches controller (node-1 serves client-a, with addr/since/load)",
              controller_1.wait(lambda e: mtype(e) == MsgType.ROSTER
                          and body_of(e).get("node_id") == "node-1"
                          and any(c.get("client_id") == "client-a"
                                  and "addr" in c and "since" in c
                                  and "load" in c
                                  for c in body_of(e).get("clients", []))))

        # -- 3. controller -> local client -> RESPONSE ------------------------------- #
        controller_1.send(envelope(MsgType.COMMAND,
                             {"kind": "exec", "target_client": "client-a",
                              "cmd": "uptime"},
                             msg_id="cmd-1"))
        check("client-a receives its COMMAND",
              client_a.wait(lambda e: mtype(e) == MsgType.COMMAND
                          and body_of(e).get("kind") == "exec"
                          and body_of(e).get("cmd") == "uptime"))
        client_a.send(envelope(MsgType.RESPONSE,
                             {"status": "ok",
                              "result": {"stdout": "up 4 days"},
                              "error": None},
                             msg_id="cmd-1"))
        check("controller receives the correlated RESPONSE (id=cmd-1)",
              controller_1.wait(lambda e: mtype(e) == MsgType.RESPONSE
                          and e.get("id") == "cmd-1"
                          and body_of(e).get("status") == "ok"))

        # -- 4. broadcast ----------------------------------------------------- #
        controller_1.send(envelope(MsgType.COMMAND, {"kind": "stop"}, msg_id="cmd-bc"))
        check("broadcast COMMAND (no target) reaches client-a",
              client_a.wait(lambda e: mtype(e) == MsgType.COMMAND
                          and body_of(e).get("kind") == "stop"))

        # -- 5. relay via mesh ------------------------------------------------ #
        client_b = FakePeer("client").connect(M2)
        client_b.send(envelope(MsgType.COMMAND,
                             {"kind": "register", "client_id": "client-b"}))
        check("m1 learns client-b via gossip (peer_for_client -> m2)",
              eventually(lambda: m1.mesh.peer_for_client("client-b") == "127.0.0.1:8548"))
        check("m1.known_clients() includes client-b",
              eventually(lambda: "client-b" in m1.mesh.known_clients()))

        controller_1.send(envelope(MsgType.COMMAND,
                             {"kind": "attack", "target_client": "client-b",
                              "attack_id": "att-1", "method": "GET",
                              "url": "http://t/"},
                             msg_id="cmd-2"))
        check("client-b receives the relayed COMMAND",
              client_b.wait(lambda e: mtype(e) == MsgType.COMMAND
                          and body_of(e).get("kind") == "attack"
                          and body_of(e).get("attack_id") == "att-1"))
        client_b.send(envelope(MsgType.RESPONSE,
                             {"attack_id": "att-1", "status": "ok",
                              "result": {"sent": 100}, "error": None},
                             msg_id="cmd-2"))
        check("controller receives the relayed RESPONSE (back along the mesh path)",
              controller_1.wait(lambda e: mtype(e) == MsgType.RESPONSE
                          and e.get("id") == "cmd-2"
                          and body_of(e).get("attack_id") == "att-1"))
        client_b.send(envelope(MsgType.METRICS,
                             {"attack_id": "att-1", "sent": 100, "ok": 100},
                             msg_id="cmd-2"))
        check("controller receives relayed METRICS (same envelope id, multi-frame)",
              controller_1.wait(lambda e: mtype(e) == MsgType.METRICS
                          and e.get("id") == "cmd-2"))

        # -- 6. no route ------------------------------------------------------ #
        controller_1.send(envelope(MsgType.COMMAND,
                             {"kind": "exec", "target_client": "ghost",
                              "cmd": "x"},
                             msg_id="cmd-3"))
        check("unknown target -> ERROR no-route",
              controller_1.wait(lambda e: mtype(e) == MsgType.ERROR
                          and body_of(e).get("code") == "no-route"
                          and e.get("id") == "cmd-3"))

        # -- 7. failover REDIRECT --------------------------------------------- #
        m2.stop()
        check("client-b is orphaned on m1 after peer loss",
              eventually(lambda: "client-b" in m1.mesh._orphans))
        client_b2 = FakePeer("client").connect(M1)
        client_b2.send(envelope(MsgType.COMMAND,
                              {"kind": "register", "client_id": "client-b"}))
        check("re-registering client-b gets REDIRECT to a survivor (m3)",
              client_b2.wait(lambda e: mtype(e) == MsgType.REDIRECT
                           and "127.0.0.1:8549" in body_of(e).get("nodes", [])))

        client_a.close()
        controller_1.close()
        client_b.close()
        client_b2.close()
    finally:
        m1.stop()
        m2.stop()
        m3.stop()

    print(f"== {'ALL PASS' if FAILS == 0 else f'{FAILS} FAILURE(S)'} ==", flush=True)
    return 1 if FAILS else 0


if __name__ == "__main__":
    raise SystemExit(main())