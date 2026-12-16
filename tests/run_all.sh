#!/usr/bin/env bash
# Run every Squall verification harness and aggregate the verdict.
#
# Usage:  bash squall/tests/run_all.sh
# Runs the five harnesses sequentially and exits 0 only if all of them pass.
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

PASS=0
FAIL=0
run() {
    local name="$1"; shift
    echo
    echo "################ $name ################"
    if "$@"; then
        PASS=$((PASS + 1))
        echo "[$name] PASS"
    else
        FAIL=$((FAIL + 1))
        echo "[$name] FAIL"
    fi
}

run "core"        python3 "$HERE/test_core.py"
run "node"        python3 "$HERE/test_node.py"
run "controller"  python3 "$HERE/test_controller.py"
run "worker"      python3 "$HERE/test_worker.py"
run "integration" bash    "$HERE/integration.sh"

echo
echo "============ run_all: $PASS passed, $FAIL failed ============"
[ "$FAIL" -eq 0 ]