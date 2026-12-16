#!/usr/bin/env python3
"""Fake node for testing the controller: one listener, roles controller/client/node.

Pushes ROSTER every 2 s; answers COMMANDs (attack → a couple of METRICS +
a RESPONSE after 2 s; stop → immediate RESPONSE).
"""
import pathlib
import socket
import sys
import threading
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from core import (
    EphemeralKey, IdentityKey, MetricsSnapshot, MsgType, TrustStore,
    body_of, envelope, get_logger, handshake, mtype,
)

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 1547
KEYS = pathlib.Path("/tmp/fake_node_keys")
identity = IdentityKey.load_or_generate(KEYS / "identity.key",
                                        KEYS / "identity.pub.key")
trust = TrustStore(pathlib.Path("/tmp/fake_node_trust.json"))
log = get_logger("fake-node")

lock = threading.Lock()
controllers: list = []
clients: dict[str, dict] = {}
client_counter = [0]


def broadcast_roster():
    with lock:
        rows = [{"client_id": cid, "addr": info["addr"],
                 "since": info["since"], "load": info["load"]}
                for cid, info in clients.items()]
        env = envelope(MsgType.ROSTER,
                       {"node_id": "node-test", "clients": rows})
        for c in list(controllers):
            try:
                c.send(env)
            except OSError:
                pass


def metrics_snap(attack_id, method, target, sent, ok, err, p95):
    snap = MetricsSnapshot(attack_id=attack_id, method=method, target=target,
                           started_ts=time.time() - 2, sent=sent, ok=ok,
                           error=err, rate_rps=sent / 2.0,
                           concurrency=100, bytes_in=sent * 300,
                           bytes_out=sent * 1200)
    snap.latency.count = ok
    snap.latency.p95 = p95
    snap.latency.p50 = p95 / 2
    snap.latency.p99 = p95 * 1.5
    return snap.to_dict()


def handle_command(conn, env):
    body = body_of(env)
    kind = body.get("kind")
    attack_id = body.get("attack_id", "")
    if kind == "attack":
        def finish():
            time.sleep(2)
            conn.send(envelope(MsgType.METRICS,
                               metrics_snap(attack_id, body.get("method", ""),
                                            body.get("url", ""),
                                            500, 495, 5, 3.0), env["id"]))
            time.sleep(2)
            conn.send(envelope(MsgType.METRICS,
                               metrics_snap(attack_id, body.get("method", ""),
                                            body.get("url", ""),
                                            1000, 990, 10, 4.2), env["id"]))
            conn.send(envelope(MsgType.RESPONSE, {
                "attack_id": attack_id, "status": "ok",
                "result": {"sent": 1000, "ok": 990, "error": 10,
                           "p95_ms": 4.2},
                "error": None,
            }, env["id"]))
        threading.Thread(target=finish, daemon=True).start()
    elif kind == "stop":
        conn.send(envelope(MsgType.RESPONSE, {
            "attack_id": attack_id, "status": "stopped",
            "result": {"sent": 0, "ok": 0}, "error": None,
        }, env["id"]))
    else:
        conn.send(envelope(MsgType.RESPONSE, {
            "attack_id": attack_id, "status": "ok",
            "result": {"echo": kind}, "error": None,
        }, env["id"]))


def serve(conn, role, peername):
    if role == "controller":
        with lock:
            controllers.append(conn)
        log.info(f"controller connected from {peername}")
        broadcast_roster()
    elif role == "client":
        with lock:
            client_counter[0] += 1
            cid = f"client-{chr(ord('a') + client_counter[0] - 1)}"
            clients[cid] = {"addr": peername, "since": time.time(),
                            "load": 0.1}
        log.info(f"client {cid} joined from {peername}")
        broadcast_roster()
    # read-and-answer loop
    try:
        while True:
            env = conn.recv()
            if env is None:
                break
            t = mtype(env)
            if t == MsgType.COMMAND:
                handle_command(conn, env)
            elif t == MsgType.PING:
                conn.send(envelope(MsgType.PONG, {}))
    finally:
        with lock:
            if conn in controllers:
                controllers.remove(conn)
            for cid, info in list(clients.items()):
                if info["addr"] == peername:
                    del clients[cid]
        conn.close()
        log.info(f"peer {peername} gone")
        broadcast_roster()


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", PORT))
    srv.listen(8)
    log.info(f"fake node listening on 127.0.0.1:{PORT}")

    def roster_loop():
        while True:
            time.sleep(2)
            broadcast_roster()

    threading.Thread(target=roster_loop, daemon=True).start()

    while True:
        sock, addr = srv.accept()
        peername = f"{addr[0]}:{addr[1]}"
        try:
            conn, _id, role = handshake(sock, identity, EphemeralKey(),
                                        "node", initiator=False,
                                        trust=trust, peername=peername)
        except Exception as exc:
            log.warning(f"handshake failed for {peername}: {exc}")
            sock.close()
            continue
        threading.Thread(target=serve, args=(conn, role, peername),
                         daemon=True).start()


if __name__ == "__main__":
    main()