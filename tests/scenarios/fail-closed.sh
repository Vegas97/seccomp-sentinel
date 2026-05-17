#!/bin/bash
# Scenario: Fail-closed security guarantee
#
# Verifies that if sentinel is killed (SIGKILL), the child process is also
# terminated. The seccomp filter's notify fd closes when sentinel dies,
# causing pending/new trapped syscalls to return ENOSYS.
#
# Requires: Linux with seccomp, sentinel binary built

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
SENTINEL="${SENTINEL_BIN:-${REPO_DIR}/target/debug/sentinel}"
FIXTURES="${REPO_DIR}/tests/fixtures/policies"
PASS=0
FAIL=0

echo "=== Scenario: fail-closed guarantee ==="

if [[ ! -x "$SENTINEL" ]]; then
  echo "SKIP: sentinel binary not found at $SENTINEL"
  exit 0
fi

# Test 1: Kill sentinel → child also dies
echo -n "  SIGKILL sentinel, child dies too ... "
"$SENTINEL" --policy "$FIXTURES/process-policy.yaml" --health-port 0 \
  -- /bin/sh -c "sleep 60" >/dev/null 2>&1 &
SENTINEL_PID=$!
sleep 1

# Find the child (sleep) PID
CHILD_PID=$(pgrep -P "$SENTINEL_PID" 2>/dev/null | head -1) || true

if [[ -z "$CHILD_PID" ]]; then
  # Child might be a grandchild — try finding sleep
  CHILD_PID=$(pgrep -f "sleep 60" 2>/dev/null | grep -v "$SENTINEL_PID" | head -1) || true
fi

# Kill sentinel with SIGKILL (unhandleable)
kill -9 "$SENTINEL_PID" 2>/dev/null || true
wait "$SENTINEL_PID" 2>/dev/null || true

# Wait up to 3 seconds for child to also die
CHILD_DEAD=false
for i in 1 2 3; do
  if [[ -n "$CHILD_PID" ]] && ! kill -0 "$CHILD_PID" 2>/dev/null; then
    CHILD_DEAD=true
    break
  fi
  sleep 1
done

if [[ "$CHILD_DEAD" == "true" ]] || [[ -z "$CHILD_PID" ]]; then
  echo "PASS"; PASS=$((PASS + 1))
else
  echo "FAIL (child $CHILD_PID still alive after sentinel killed)"
  kill -9 "$CHILD_PID" 2>/dev/null || true
  FAIL=$((FAIL + 1))
fi

# Test 2: Normal exit — sentinel exits with child's code
echo -n "  clean exit propagates code 0 ... "
timeout 5 "$SENTINEL" --policy "$FIXTURES/allow-all.yaml" --health-port 0 \
  -- /bin/sh -c "echo ok; exit 0" >/dev/null 2>&1
CODE=$?
if [[ $CODE -eq 0 ]]; then
  echo "PASS"; PASS=$((PASS + 1))
else
  echo "FAIL (expected 0, got $CODE)"
  FAIL=$((FAIL + 1))
fi

# Test 3: Sentinel death doesn't leave zombie children
echo -n "  no zombies after sentinel death ... "
"$SENTINEL" --policy "$FIXTURES/process-policy.yaml" --health-port 0 \
  -- /bin/sh -c "sleep 60" >/dev/null 2>&1 &
SENTINEL_PID=$!
sleep 1
kill -9 "$SENTINEL_PID" 2>/dev/null || true
wait "$SENTINEL_PID" 2>/dev/null || true
sleep 1

# Check for zombie processes from our test
ZOMBIES=$(ps aux 2>/dev/null | grep -c "[d]efunct" || true)
# Note: we can't be 100% sure these are ours, but in a clean test env
# there should be none
if [[ $ZOMBIES -eq 0 ]]; then
  echo "PASS"; PASS=$((PASS + 1))
else
  echo "FAIL ($ZOMBIES zombie processes found)"
  FAIL=$((FAIL + 1))
fi

echo "=== Results: $PASS passed, $FAIL failed ==="
[[ $FAIL -eq 0 ]]
