#!/bin/bash
# Scenario: Signal handling and exit code propagation
#
# Verifies SIGTERM/SIGINT forwarding to child, exit code propagation,
# and clean startup/shutdown JSON logging.
#
# Requires: Linux with seccomp, sentinel binary built

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
SENTINEL="${SENTINEL_BIN:-${REPO_DIR}/target/debug/sentinel}"
FIXTURES="${REPO_DIR}/tests/fixtures/policies"
PASS=0
FAIL=0

# Wait for a background process to be running (up to 5s)
wait_for_pid() {
  local pid="$1"
  for i in $(seq 1 10); do
    if kill -0 "$pid" 2>/dev/null; then
      return 0
    fi
    sleep 0.5
  done
  return 1
}

echo "=== Scenario: signal handling ==="

if [[ ! -x "$SENTINEL" ]]; then
  echo "SKIP: sentinel binary not found at $SENTINEL"
  exit 0
fi

# Test 1: Exit code 0 propagation
echo -n "  exit code 0 propagated ... "
"$SENTINEL" --policy "$FIXTURES/allow-all.yaml" --health-port 0 \
  -- /bin/sh -c "exit 0" >/dev/null 2>&1
CODE=$?
if [[ $CODE -eq 0 ]]; then
  echo "PASS"; PASS=$((PASS + 1))
else
  echo "FAIL (expected 0, got $CODE)"
  FAIL=$((FAIL + 1))
fi

# Test 2: Exit code 42 propagation
echo -n "  exit code 42 propagated ... "
"$SENTINEL" --policy "$FIXTURES/allow-all.yaml" --health-port 0 \
  -- /bin/sh -c "exit 42" >/dev/null 2>&1
CODE=$?
if [[ $CODE -eq 42 ]]; then
  echo "PASS"; PASS=$((PASS + 1))
else
  echo "FAIL (expected 42, got $CODE)"
  FAIL=$((FAIL + 1))
fi

# Test 3: Exit code 1 propagation
echo -n "  exit code 1 propagated ... "
"$SENTINEL" --policy "$FIXTURES/allow-all.yaml" --health-port 0 \
  -- /bin/sh -c "exit 1" >/dev/null 2>&1
CODE=$?
if [[ $CODE -eq 1 ]]; then
  echo "PASS"; PASS=$((PASS + 1))
else
  echo "FAIL (expected 1, got $CODE)"
  FAIL=$((FAIL + 1))
fi

# Test 4: SIGTERM forwarded — sentinel and child exit
echo -n "  SIGTERM forwarded to child ... "
"$SENTINEL" --policy "$FIXTURES/allow-all.yaml" --health-port 0 \
  -- /bin/sh -c "sleep 60" >/dev/null 2>&1 &
BG_PID=$!

if wait_for_pid "$BG_PID"; then
  kill -TERM "$BG_PID" 2>/dev/null || true
  # Wait up to 3 seconds for exit
  for i in 1 2 3; do
    if ! kill -0 "$BG_PID" 2>/dev/null; then
      break
    fi
    sleep 1
  done

  if ! kill -0 "$BG_PID" 2>/dev/null; then
    echo "PASS"; PASS=$((PASS + 1))
  else
    echo "FAIL (sentinel still alive after SIGTERM)"
    kill -9 "$BG_PID" 2>/dev/null || true
    FAIL=$((FAIL + 1))
  fi
else
  echo "FAIL (sentinel exited before SIGTERM could be sent)"
  FAIL=$((FAIL + 1))
fi
wait "$BG_PID" 2>/dev/null || true

# Test 5: SIGHUP forwarded — sentinel and child exit
# SIGINT cannot be tested end-to-end via background bash processes because
# POSIX requires background jobs to inherit SIGINT=SIG_IGN, which persists
# across exec — the child ignores the forwarded SIGINT. SIGINT forwarding
# is verified at the unit level (pid1::forwards_sigint_to_child).
# SIGHUP tests the same forward_signal_handler code path as SIGINT.
echo -n "  SIGHUP forwarded to child ... "
"$SENTINEL" --policy "$FIXTURES/allow-all.yaml" --health-port 0 \
  -- /bin/sh -c "sleep 60" >/dev/null 2>&1 &
BG_PID=$!

if wait_for_pid "$BG_PID"; then
  kill -HUP "$BG_PID" 2>/dev/null || true
  for i in 1 2 3 4 5; do
    if ! kill -0 "$BG_PID" 2>/dev/null; then
      break
    fi
    sleep 1
  done

  if ! kill -0 "$BG_PID" 2>/dev/null; then
    echo "PASS"; PASS=$((PASS + 1))
  else
    echo "FAIL (sentinel still alive after SIGHUP)"
    kill -9 "$BG_PID" 2>/dev/null || true
    FAIL=$((FAIL + 1))
  fi
else
  echo "FAIL (sentinel exited before SIGHUP could be sent)"
  FAIL=$((FAIL + 1))
fi
wait "$BG_PID" 2>/dev/null || true

# Test 6: Clean startup/shutdown JSON events
echo -n "  startup and shutdown events logged ... "
OUTPUT=$(timeout 5 "$SENTINEL" --policy "$FIXTURES/allow-all.yaml" --health-port 0 \
  -- /bin/sh -c "exit 0" 2>&1) || true
HAS_STARTUP=$(echo "$OUTPUT" | grep -c '"event":"startup"' || true)
HAS_SHUTDOWN=$(echo "$OUTPUT" | grep -c '"event":"shutdown"' || true)
if [[ $HAS_STARTUP -ge 1 ]] && [[ $HAS_SHUTDOWN -ge 1 ]]; then
  echo "PASS"; PASS=$((PASS + 1))
else
  echo "FAIL (startup=$HAS_STARTUP, shutdown=$HAS_SHUTDOWN)"
  FAIL=$((FAIL + 1))
fi

# Test 7: SIGTERM exit code is 128+15=143
echo -n "  SIGTERM produces exit code 143 ... "
"$SENTINEL" --policy "$FIXTURES/allow-all.yaml" --health-port 0 \
  -- /bin/sh -c "sleep 60" >/dev/null 2>&1 &
BG_PID=$!
wait_for_pid "$BG_PID"
kill -TERM "$BG_PID" 2>/dev/null || true
wait "$BG_PID" 2>/dev/null
CODE=$?
if [[ $CODE -eq 143 ]]; then
  echo "PASS"; PASS=$((PASS + 1))
else
  echo "FAIL (expected 143, got $CODE)"
  FAIL=$((FAIL + 1))
fi

echo "=== Results: $PASS passed, $FAIL failed ==="
[[ $FAIL -eq 0 ]]
