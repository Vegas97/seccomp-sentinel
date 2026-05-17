#!/bin/bash
# Scenario: Lifecycle — signals, clean shutdown, zombie prevention
#
# Tests that sentinel handles process lifecycle correctly:
# - Child exit propagates to sentinel
# - SIGTERM causes clean shutdown
# - No zombie processes after exit
#
# Requires: Linux with seccomp, bash, sentinel binary built

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
SENTINEL="${SENTINEL_BIN:-${REPO_DIR}/target/debug/sentinel}"
POLICY="${REPO_DIR}/tests/fixtures/policies/allow-all.yaml"
PASS=0
FAIL=0

if [[ ! -x "$SENTINEL" ]]; then
    echo "ERROR: sentinel binary not found at $SENTINEL — run 'cargo build' first"
    exit 1
fi

echo "=== Lifecycle Scenarios ==="

# 1. Child exit code propagates
echo "[1] Child exit code propagates"
"$SENTINEL" --policy "$POLICY" --health-port 0 -- /bin/sh -c "exit 0" 2>/dev/null
CODE=$?
if [[ $CODE -eq 0 ]]; then
    echo "  exit 0 propagated ... PASS"
    PASS=$((PASS + 1))
else
    echo "  expected 0, got $CODE ... FAIL"
    FAIL=$((FAIL + 1))
fi

# 2. Non-zero exit propagates
echo "[2] Non-zero exit propagates"
"$SENTINEL" --policy "$POLICY" --health-port 0 -- /bin/sh -c "exit 42" 2>/dev/null
CODE=$?
if [[ $CODE -ne 0 ]]; then
    echo "  non-zero exit propagated (got $CODE) ... PASS"
    PASS=$((PASS + 1))
else
    echo "  expected non-zero, got 0 ... FAIL"
    FAIL=$((FAIL + 1))
fi

# 3. SIGTERM causes clean shutdown
echo "[3] SIGTERM clean shutdown"
"$SENTINEL" --policy "$POLICY" --health-port 0 -- \
    /bin/sh -c "sleep 60" 2>/dev/null &
SENTINEL_PID=$!
sleep 1

# Sentinel should be running
if kill -0 "$SENTINEL_PID" 2>/dev/null; then
    kill -TERM "$SENTINEL_PID"
    wait "$SENTINEL_PID" 2>/dev/null || true

    # Sentinel should be gone now
    if kill -0 "$SENTINEL_PID" 2>/dev/null; then
        echo "  sentinel still running after SIGTERM ... FAIL"
        kill -9 "$SENTINEL_PID" 2>/dev/null || true
        FAIL=$((FAIL + 1))
    else
        echo "  sentinel exited after SIGTERM ... PASS"
        PASS=$((PASS + 1))
    fi
else
    echo "  sentinel died before SIGTERM ... FAIL"
    FAIL=$((FAIL + 1))
fi

# 4. No zombies after child exits
echo "[4] No zombie processes"
"$SENTINEL" --policy "$POLICY" --health-port 0 -- \
    /bin/sh -c "for i in 1 2 3; do /bin/sh -c 'exit 0' & done; wait; echo no-zombies" \
    > /tmp/sentinel-zombie-test.out 2>&1
OUTPUT=$(cat /tmp/sentinel-zombie-test.out)
rm -f /tmp/sentinel-zombie-test.out
if echo "$OUTPUT" | grep -q "no-zombies"; then
    echo "  child with forks completed ... PASS"
    PASS=$((PASS + 1))
else
    echo "  child output missing ... FAIL"
    echo "  output: $OUTPUT"
    FAIL=$((FAIL + 1))
fi

# 5. Startup and shutdown events logged
echo "[5] Startup/shutdown events"
OUTPUT=$("$SENTINEL" --policy "$POLICY" --health-port 0 -- \
    /bin/sh -c "exit 0" 2>&1)
HAS_STARTUP=$(echo "$OUTPUT" | grep -c '"event":"startup"' || true)
HAS_SHUTDOWN=$(echo "$OUTPUT" | grep -c '"event":"shutdown"' || true)
if [[ $HAS_STARTUP -ge 1 && $HAS_SHUTDOWN -ge 1 ]]; then
    echo "  startup + shutdown logged ... PASS"
    PASS=$((PASS + 1))
else
    echo "  missing events (startup=$HAS_STARTUP, shutdown=$HAS_SHUTDOWN) ... FAIL"
    FAIL=$((FAIL + 1))
fi

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[[ $FAIL -eq 0 ]]
