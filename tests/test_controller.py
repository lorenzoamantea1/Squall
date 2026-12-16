#!/usr/bin/env python3
"""Controller integration test against the fake node.

Starts fake_node.py on :1547, points a real Controller at it, asserts:
topology() shows the client client, send_command routes + resolves, metrics +
rollups land, campaigns fire, and shell commands produce output.
"""
import pathlib
import subprocess
import sys
import time

SQUALL_ROOT = str(pathlib.Path(__file__).resolve().parents[1])
FAKE_NODE = str(pathlib.Path(__file__).resolve().parent / "fake_node.py")
sys.path.insert(0, SQUALL_ROOT)

from core import IdentityKey, TrustStore, get_logger

from controller.campaigns import CampaignManager
from controller.commands import CommandProcessor
from controller.controller import Controller
from controller.store import Store

NODE_ADDR = "127.0.0.1:1547"
FAILURES = []


def check(name, cond, detail=""):
    status = "PASS" if cond else "FAIL"
    print(f"  [{status}] {name}" + (f" — {detail}" if detail and not cond else ""))
    if not cond:
        FAILURES.append(name)


def wait_for(fn, timeout=10.0, interval=0.2):
    deadline = time.time() + timeout
    while time.time() < deadline:
        val = fn()
        if val:
            return val
        time.sleep(interval)
    return None


def main():
    node = subprocess.Popen(
        [sys.executable, FAKE_NODE, "1547"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1.0)

    data = pathlib.Path("/tmp/controller_test_data")
    store = Store(data / "squall.db")
    identity = IdentityKey.load_or_generate(data / "keys/identity.key",
                                            data / "keys/identity.pub.key")
    trust = TrustStore(data / "trust.json")
    cfg = {"identity": {"name": "controller-test"}, "nodes": {"hosts": [NODE_ADDR]},
           "operators": {"users": {}}}
    controller = Controller(cfg, identity, trust, store=store,
                            controller_id="controller-test", logger=get_logger("controller.test"))
    campaigns = CampaignManager(store, controller)
    controller.start()
    campaigns.start()

    try:
        # -- client joins the fake node ---------------------------------------- #
        client = subprocess.Popen(
            [sys.executable, "-c", f"""
import sys, socket, time, pathlib
sys.path.insert(0, {SQUALL_ROOT!r})
from core import IdentityKey, EphemeralKey, TrustStore, handshake
K = pathlib.Path("/tmp/fake_client_keys")
ident = IdentityKey.load_or_generate(K / "identity.key", K / "identity.pub.key")
trust = TrustStore(pathlib.Path("/tmp/fake_client_trust.json"))
sock = socket.create_connection(("127.0.0.1", 1547), 10)
handshake(sock, ident, EphemeralKey(), "client", initiator=True, trust=trust)
time.sleep(30)
"""], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        # -- 1. topology shows the client ------------------------------------- #
        topo = wait_for(lambda: next(
            (t for t in [controller.topology()]
             if any(c["client_id"] == "client-a" for c in t["clients"])),
            None), timeout=10)
        check("topology shows client-a", topo is not None)
        check("client routed to node",
              controller._client_to_node.get("client-a") == NODE_ADDR,
              str(controller._client_to_node))
        nodes = controller.nodes()
        check("node visible + connected",
              any(m["addr"] == NODE_ADDR and m["connected"] for m in nodes))
        check("node_id from ROSTER",
              any(m["node_id"] == "node-test" for m in nodes))

        # -- 2. send_command routes + resolves --------------------------------- #
        msg_id = controller.send_command(
            "client-a", "attack", method="GET", url="http://t/",
            duration=5, concurrency=50, rate=0)
        check("send_command returns envelope id", msg_id.startswith("cmd-"))
        body = controller.wait(msg_id, timeout=10)
        check("RESPONSE resolves", body is not None)
        check("RESPONSE status ok",
              body and body.get("status") == "ok", str(body))
        check("RESPONSE result",
              body and body.get("result", {}).get("sent") == 1000, str(body))
        attack_id = msg_id  # attack_id defaults to the envelope id
        check("attack tracked",
              any(a["attack_id"] == attack_id for a in controller.attacks()))
        check("attack status completed",
              next(a for a in controller.attacks()
                   if a["attack_id"] == attack_id)["status"] == "ok")

        # -- 3. metrics + rollups ------------------------------------------------ #
        time.sleep(0.5)
        snaps = controller.metrics()
        check("metrics collected", attack_id in snaps, str(list(snaps)))
        check("metrics rate", snaps.get(attack_id, {}).get("rate_rps", 0) > 0)
        roll = store.rollups(attack_id)
        check("sqlite rollup written", len(roll) >= 1, str(roll))

        # -- 4. unknown client falls back to any live node (relay) --------------- #
        try:
            mid = controller.send_command("nobody", "attack", url="http://x/")
            body = controller.wait(mid, timeout=8)
            check("unknown client relay-routed", body is not None, str(body))
        except Exception as exc:
            check("unknown client relay-routed", False, str(exc))

        # -- 5. campaigns --------------------------------------------------------- #
        proc = CommandProcessor(controller, store, campaigns, cfg, trust,
                                role="admin")
        out = proc.execute(
            'campaign create storm1 --attacks "client-a GET http://t/ 5 50 0" '
            "--schedule once")
        check("campaign create", "created" in out, out)
        out = proc.execute("campaign run storm1")
        check("campaign run", "fired" in out, out)
        run = wait_for(lambda: next(
            (r for r in store.list_runs() if r["campaign"] == "storm1"
             and r["status"] != "running"), None), timeout=10)
        check("campaign run row closed via hook", run is not None,
              str(store.list_runs()))
        check("campaign run status ok",
              run and run["status"] == "ok", str(run))
        out = proc.execute("campaign list")
        check("campaign list", "storm1" in out, out)
        out = proc.execute("campaign stop storm1")
        check("campaign stop", "stopped" in out, out)

        # -- 6. role gating -------------------------------------------------------- #
        viewer = CommandProcessor(controller, store, campaigns, cfg, trust,
                                  role="viewer")
        out = viewer.execute("attack start client-a GET http://t/ 5")
        check("viewer blocked from attack start",
              "permission denied" in out, out)
        out = viewer.execute("clients")
        check("viewer allowed clients", "client-a" in out, out)
        out = viewer.execute("topology")
        check("viewer topology", "node-test" in out, out)

        # -- 7. shell commands produce output ------------------------------------- #
        for cmd, needle in [("topology", "node-test"),
                            ("clients", "client-a"),
                            ("nodes", "node-test"),
                            ("nodes mesh", "node-test"),
                            ("attack list", attack_id),
                            (f"metrics {attack_id}", "1000"),
                            ("trust", "client" if False else "IDENTITY"),
                            ("log", "controller"),
                            ("help", "attack"),
                            ("role", "admin")]:
            out = proc.execute(cmd)
            check(f"cmd {cmd!r}", needle in out, out[:200])

        # -- 8. SSE subscription --------------------------------------------------- #
        q = controller.subscribe()
        controller._emit("test-event", {"x": 1})
        item = q.get(timeout=2)
        check("sse subscribe/emit", item["event"] == "test-event")
        controller.unsubscribe(q)

        client.kill()
    finally:
        campaigns.shutdown()
        controller.stop()
        store.close()
        node.kill()
        node.wait(timeout=3)

    print()
    if FAILURES:
        print(f"{len(FAILURES)} FAILURE(S): {FAILURES}")
        return 1
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())