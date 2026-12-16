#!/usr/bin/env python3
"""Squall core/ invariants — ReplayWindow, handshake + AEAD framing over a
socketpair, envelope round-trip, latency histogram. Pure core/ (no components).

Run:  python3 squall/tests/test_core.py
"""
import pathlib
import socket, sys, threading, time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import core.crypto as wc
wc.REKEY_EVERY = 2000  # shrink for a fast epoch-boundary test
from core.crypto import IdentityKey, EphemeralKey, REKEY_EVERY
from core.frame import ReplayWindow
from core.protocol import handshake, MsgType, envelope, mtype, body_of
from core.metrics import MetricsSnapshot, LatencyHistogram

# --- ReplayWindow ---
rw = ReplayWindow(size=8)
assert rw.check(0) and rw.check(1) and rw.check(2)
assert not rw.check(1), "replay 1"
assert not rw.check(0), "replay 0"
assert rw.check(3) and rw.check(9)          # jumps forward
assert not rw.check(3), "replay after jump"
assert rw.check(20)                          # 20 - 9 = 11 >= size -> fresh
assert rw.check(15)                          # 15 is inside window [13..20], fresh
assert not rw.check(12), "12 fell out of window (max=20, size=8)"
assert not rw.check(15), "15 now seen"
print("ReplayWindow OK")

# --- Handshake + encrypt/decrypt over a socketpair ---
a, b = socket.socketpair()
ida, idb = IdentityKey(), IdentityKey()
ea, eb = EphemeralKey(), EphemeralKey()

result = {}
def server():
    conn, pid, prole = handshake(b, idb, eb, "node", initiator=False)
    result["srv"] = (conn, pid, prole)
def client():
    conn, pid, prole = handshake(a, ida, ea, "client", initiator=True)
    result["cli"] = (conn, pid, prole)

tc = threading.Thread(target=client); ts = threading.Thread(target=server)
tc.start(); ts.start(); tc.join(); ts.join()
cli_conn, cli_pid, cli_prole = result["cli"]
srv_conn, srv_pid, srv_prole = result["srv"]
assert cli_pid == idb.public_bytes and srv_pid == ida.public_bytes
assert cli_prole == "node" and srv_prole == "client"
print("Handshake + mutual identity OK")

# client -> server
cli_conn.send(envelope(MsgType.COMMAND, {"kind": "attack", "target": "x"}))
env = srv_conn.recv()
assert mtype(env) == MsgType.COMMAND and body_of(env)["kind"] == "attack"
# server -> client
srv_conn.send(envelope(MsgType.RESPONSE, {"ok": True}, msg_id=env["id"]))
env2 = cli_conn.recv()
assert mtype(env2) == MsgType.RESPONSE and body_of(env2)["ok"] is True
print("Bidirectional encrypt/decrypt OK")

# --- Rekey across the epoch boundary ---
N = REKEY_EVERY + 100
t0 = time.time()
def sender():
    for i in range(N):
        cli_conn.send(envelope(MsgType.PING, {"i": i}))
tsend = threading.Thread(target=sender); tsend.start()
for i in range(N):
    env = srv_conn.recv()
    assert body_of(env)["i"] == i, f"seq/order broke at {i}"
tsend.join()
print(f"Rekey across epoch OK ({N} frames, {time.time()-t0:.2f}s)")

# --- Metrics histogram ---
h = LatencyHistogram()
for ms in [1, 5, 10, 50, 100, 500, 1000, 5000]:
    h.record(ms)
s = h.summary()
assert s.count == 8 and s.p50 >= 10 and s.max >= 5000
m = MetricsSnapshot(attack_id="a", method="GET", target="t", sent=8, ok=8)
m2 = MetricsSnapshot.from_dict(m.to_dict())
assert m2.attack_id == "a" and m2.sent == 8
print("Metrics OK")
print("ALL CORE TESTS PASS")