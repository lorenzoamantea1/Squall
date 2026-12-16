#!/usr/bin/env python3
"""Fake-node integration test for client/worker.py.

Node side: blocking-socket fake speaking the protocol on 9911 (+9912 for
the REDIRECT leg). Client side: real ClientWorker + Engine + local bench target.

Phases exercised:
  1. handshake + first frame COMMAND{kind: register}
  2. attack command -> METRICS stream -> RESPONSE{status: ok}
  3. ping -> PONG
  4. exec  -> RESPONSE{stdout}
  5. REDIRECT -> worker reconnects to node #2, re-registers
  6. shutdown (request_stop) -> clean exit
"""
import asyncio
import pathlib
import socket
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import core
from core import MsgType, body_of, envelope, get_logger, mtype

from bench.target import start_local
from client.engine.scheduler import Engine
from client.plugins import load_plugins
from client.worker import ClientWorker

log = get_logger("fake_node_test")
RESULTS = []


def check(name, ok, detail=""):
    RESULTS.append((name, ok, detail))
    print(f"  [{'PASS' if ok else 'FAIL'}] {name} {detail}", flush=True)


from pathlib import Path

NODE_ID = core.IdentityKey.load_or_generate(
    Path("/tmp/fm_node_priv.key"), Path("/tmp/fm_node_pub.key")
)
CLIENT_ID = core.IdentityKey.load_or_generate(
    Path("/tmp/fm_client_priv.key"), Path("/tmp/fm_client_pub.key")
)


def _listen(port):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(2)
    return srv


def node_session(conn, label, expect_register=True, final_goodbye=False):
    """Serve one client connection: register check (+ optional phases)."""
    if expect_register:
        env = conn.recv()
        if env is None:
            check(f"{label}: register frame", False, "connection closed early")
            return None
        b = body_of(env)
        check(
            f"{label}: register frame",
            mtype(env) == MsgType.COMMAND and b.get("kind") == "register",
            f"client_id={b.get('client_id')!r}",
        )
    return conn


def run_nodes(url):
    """Node #1 (9911): full phase script. Node #2 (9912): redirect leg."""
    srv1 = _listen(9911)
    srv2 = _listen(9912)
    conns = []

    def accept(srv):
        sock, _ = srv.accept()
        conn, _pid, role = core.handshake(
            sock, NODE_ID, core.EphemeralKey(), "node",
            initiator=False, peername="fake-node",
        )
        conns.append(conn)
        return conn

    # -- node #1 ------------------------------------------------------------
    conn1 = accept(srv1)
    print("[node1] client connected", flush=True)
    env = conn1.recv()
    b = body_of(env)
    check("register frame", mtype(env) == MsgType.COMMAND
          and b.get("client_id") == "test-client",
          f"client_id={b.get('client_id')!r}")

    # attack
    conn1.send(envelope(MsgType.COMMAND, {
        "kind": "attack", "method": "GET", "url": url,
        "duration": 3, "concurrency": 16,
    }, msg_id="m-attack"))
    metrics = []
    resp = None
    t0 = time.time()
    while time.time() - t0 < 12:
        env = conn1.recv()
        if env is None:
            break
        mt, b = mtype(env), body_of(env)
        if mt == MsgType.METRICS:
            metrics.append(b)
            print(f"[node1] METRICS sent={b.get('sent')} "
                  f"rate={b.get('rate_rps')}", flush=True)
        elif mt == MsgType.RESPONSE:
            resp = b
            break
    check("metrics streamed", len(metrics) >= 1, f"got {len(metrics)}")
    check("attack RESPONSE ok",
          resp is not None and resp.get("status") == "ok"
          and resp.get("kind") == "attack",
          f"result={resp.get('result') if resp else None}")
    if resp:
        r = resp.get("result") or {}
        check("attack sent>0", r.get("sent", 0) > 0, f"sent={r.get('sent')}")

    # ping
    conn1.send(envelope(MsgType.COMMAND, {"kind": "ping"}, msg_id="m-ping"))
    pong = None
    while True:
        env = conn1.recv()
        if env is None:
            break
        if mtype(env) == MsgType.PONG:
            pong = env
            break
    check("ping -> PONG", pong is not None
          and pong.get("id") == "m-ping")

    # exec
    conn1.send(envelope(MsgType.COMMAND, {
        "kind": "exec", "cmd": "echo hello-from-client",
    }, msg_id="m-exec"))
    ex = None
    while True:
        env = conn1.recv()
        if env is None:
            break
        if mtype(env) == MsgType.RESPONSE and body_of(env).get("kind") == "exec":
            ex = body_of(env)
            break
    check("exec -> stdout", ex is not None
          and "hello-from-client" in (ex.get("result") or {}).get("stdout", ""),
          f"result={ex.get('result') if ex else None}")

    # redirect
    conn1.send(envelope(MsgType.REDIRECT, {
        "nodes": ["127.0.0.1:9912"], "reason": "test-redirect",
    }))
    conn1.close()

    # -- node #2 (redirect target) -------------------------------------------
    conn2 = accept(srv2)
    print("[node2] client reconnected via redirect", flush=True)
    env = conn2.recv()
    b = body_of(env)
    check("re-register after REDIRECT",
          mtype(env) == MsgType.COMMAND and b.get("kind") == "register"
          and b.get("client_id") == "test-client")
    conn2.send(envelope(MsgType.GOODBYE, {"reason": "final"}))
    time.sleep(0.3)
    conn2.close()
    srv1.close()
    srv2.close()


async def main():
    tgt = await start_local("127.0.0.1")
    print(f"[target] {tgt.http_url}", flush=True)
    load_plugins(logger=log)
    engine = Engine(default_concurrency=16, max_concurrency=64, logger=log)
    worker = ClientWorker(
        engine,
        client_id="test-client",
        identity=CLIENT_ID,
        node_host="127.0.0.1",
        node_port=9911,
        metrics_interval_s=1.0,
        logger=log,
    )
    task = asyncio.create_task(worker.run())
    await asyncio.sleep(0.3)  # let client connect before node accepts
    await asyncio.to_thread(run_nodes, tgt.http_url)
    await asyncio.sleep(1.5)  # redirect + reconnect + backoff window
    worker.request_stop()
    try:
        await asyncio.wait_for(task, timeout=8)
        check("worker shutdown clean", True)
    except asyncio.TimeoutError:
        check("worker shutdown clean", False, "still running after stop")
    await tgt.shutdown()
    engine.stop_all()

    n_fail = sum(1 for _, ok, _ in RESULTS if not ok)
    print(f"\n== {len(RESULTS) - n_fail}/{len(RESULTS)} checks passed ==",
          flush=True)
    return 1 if n_fail else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))