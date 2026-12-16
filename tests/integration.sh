#!/usr/bin/env bash
# Squall end-to-end integration test: test target + node + client + controller(--api).
#
# Run:  bash squall/tests/integration.sh   (or via squall/tests/run_all.sh)
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE/.." || exit 1

# the sandbox blocks :547 — run the node on :8557 and point the controller there.
# data/ is gitignored and auto-created on first run, so seed controller.toml when
# it is absent (a fresh clone has none); otherwise just retarget the hosts line.
TOML="controller/data/controller.toml"
mkdir -p controller/data
if [ ! -f "$TOML" ]; then
    printf '[nodes]\nhosts = ["127.0.0.1:8557"]\n' > "$TOML"
else
    sed -i 's/^hosts = .*/hosts = ["127.0.0.1:8557"]/' "$TOML"
fi
cleanup() { kill $TGT $NODE $CLIENT $CONTROLLER 2>/dev/null; wait 2>/dev/null; }
trap cleanup EXIT

python3 tests/target.py --port 8765      > /tmp/it_tgt.log  2>&1 & TGT=$!
python3 node/main.py   --host 127.0.0.1 --port 8557 > /tmp/it_node.log 2>&1 & NODE=$!
sleep 2
python3 client/main.py --node 127.0.0.1:8557       > /tmp/it_client.log 2>&1 & CLIENT=$!
sleep 3
python3 controller/main.py    --api --port 8080     > /tmp/it_controller.log 2>&1 & CONTROLLER=$!
sleep 4

echo "===== TOPOLOGY ====="; curl -s --max-time 5 localhost:8080/api/topology; echo
echo "===== CLIENTS =====";  curl -s --max-time 5 localhost:8080/api/clients;  echo
CID=$(curl -s --max-time 5 localhost:8080/api/clients \
  | python3 -c "import sys,json;d=json.load(sys.stdin);r=d if isinstance(d,list) else d.get('clients',d);print((r[0].get('client_id') or r[0].get('id') or '') if r else '')" 2>/dev/null)
echo "===== resolved client_id='$CID' ====="

echo "===== START ATTACK ====="
curl -s --max-time 5 -X POST localhost:8080/api/attacks/start \
  -H 'Content-Type: application/json' \
  -d "{\"client\":\"$CID\",\"method\":\"GET\",\"url\":\"http://127.0.0.1:8765/\",\"duration\":6,\"concurrency\":30}"; echo
sleep 8

echo "===== ATTACKS =====";      curl -s --max-time 5 localhost:8080/api/attacks; echo
echo "===== METRICS (prom) ====="; curl -s --max-time 5 localhost:8080/metrics | grep -iE "attack|client_|rps" | head -12
echo "===== DASHBOARD / =====";  curl -s --max-time 5 localhost:8080/ | head -6
echo "===== SSE /events (2s) ====="; curl -s --max-time 2 localhost:8080/events | head -4
echo "===== CLIENT LOG =====";     grep -iE "attack|sent=|register|redirect|error" /tmp/it_client.log | tail -8
echo "===== NODE LOG =====";       grep -iE "roster|register|command|relay|client" /tmp/it_node.log | tail -6
echo "===== CONTROLLER LOG ====="; tail -6 /tmp/it_controller.log
echo "===== TGT LOG =====";        tail -3 /tmp/it_tgt.log

# ---- verdict: the attack must have actually run (sent > 0, error == 0) ---- #
echo "===== RESULT ====="
SUMMARY=$(grep -oE "sent=[0-9]+ ok=[0-9]+ error=[0-9]+" /tmp/it_client.log | tail -1)
echo "client attack summary: ${SUMMARY:-<none>}"
SENT=$(printf '%s' "$SUMMARY" | sed -nE 's/.*sent=([0-9]+).*/\1/p')
ERR=$(printf '%s' "$SUMMARY" | sed -nE 's/.*error=([0-9]+).*/\1/p')
if [ -n "$SENT" ] && [ "$SENT" -gt 0 ] && [ "${ERR:-1}" -eq 0 ]; then
    echo "INTEGRATION PASS"
    exit 0
fi
echo "INTEGRATION FAIL"
exit 1
