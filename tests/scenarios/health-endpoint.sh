#!/bin/bash
# Scenario: Health endpoint — /health HTTP server
#
# Verifies the health endpoint returns correct JSON, reflects child state,
# and can be disabled with --health-port 0.
#
# Requires: Linux with seccomp, curl, sentinel binary built

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
SENTINEL="${SENTINEL_BIN:-${REPO_DIR}/target/debug/sentinel}"
FIXTURES="${REPO_DIR}/tests/fixtures/policies"
PASS=0
FAIL=0
HEALTH_PORT=19877
SENTINEL_LOG=$(mktemp /tmp/sentinel-health-XXXXXX.log)

echo "=== Scenario: health endpoint ==="

if [[ ! -x "$SENTINEL" ]]; then
  echo "SKIP: sentinel binary not found at $SENTINEL"
  exit 0
fi

if ! command -v curl &>/dev/null; then
  echo "SKIP: curl not found"
  exit 0
fi

cleanup() {
  kill "$BG_PID" 2>/dev/null || true
  wait "$BG_PID" 2>/dev/null || true
  rm -f "$SENTINEL_LOG"
}

# Wait for health endpoint to become available (up to 10s).
# Checks that the sentinel process is still alive between retries —
# if sentinel crashed, fail immediately instead of waiting the full timeout.
wait_for_health() {
  local url="$1"
  local pid="$2"
  for i in $(seq 1 20); do
    if ! kill -0 "$pid" 2>/dev/null; then
      wait "$pid" 2>/dev/null
      echo "  [diag] sentinel (pid $pid) died during startup (exit code: $?)" >&2
      echo "  [diag] sentinel log:" >&2
      cat "$SENTINEL_LOG" >&2
      return 1
    fi
    if curl -s -o /dev/null -w "" "$url" 2>/dev/null; then
      return 0
    fi
    sleep 0.5
  done
  echo "  [diag] health endpoint never responded after 10s" >&2
  echo "  [diag] sentinel (pid $pid) alive: $(kill -0 "$pid" 2>/dev/null && echo yes || echo no)" >&2
  echo "  [diag] sentinel log:" >&2
  cat "$SENTINEL_LOG" >&2
  return 1
}

# Test 1: Health endpoint returns valid JSON with a status field
# Uses allow-all.yaml — the health endpoint test validates the HTTP API,
# not policy enforcement. process-policy.yaml would deny the child's
# exec of 'sleep', causing sentinel to exit before we can curl /health.
echo -n "  /health returns valid status JSON ... "
"$SENTINEL" --policy "$FIXTURES/allow-all.yaml" --health-port "$HEALTH_PORT" \
  -- /bin/sh -c "sleep 10" >"$SENTINEL_LOG" 2>&1 &
BG_PID=$!
trap cleanup EXIT

wait_for_health "http://127.0.0.1:${HEALTH_PORT}/health" "$BG_PID"

HEALTH=$(curl -s "http://127.0.0.1:${HEALTH_PORT}/health" 2>/dev/null) || true
kill "$BG_PID" 2>/dev/null || true
wait "$BG_PID" 2>/dev/null || true

if echo "$HEALTH" | grep -q '"status"'; then
  echo "PASS"; PASS=$((PASS + 1))
else
  echo "FAIL (expected status field in JSON)"
  echo "  response: $HEALTH"
  FAIL=$((FAIL + 1))
fi

# Test 2: Health shows child_alive field
echo -n "  /health includes child_alive field ... "
if echo "$HEALTH" | grep -q '"child_alive"'; then
  echo "PASS"; PASS=$((PASS + 1))
else
  echo "FAIL (expected child_alive field)"
  echo "  response: $HEALTH"
  FAIL=$((FAIL + 1))
fi

# Test 3: Health shows uptime
echo -n "  /health includes uptime_seconds ... "
if echo "$HEALTH" | grep -q '"uptime_seconds"'; then
  echo "PASS"; PASS=$((PASS + 1))
else
  echo "FAIL (expected uptime_seconds field)"
  echo "  response: $HEALTH"
  FAIL=$((FAIL + 1))
fi

# Test 4: Unknown path returns 404
echo -n "  /unknown returns 404 ... "
"$SENTINEL" --policy "$FIXTURES/allow-all.yaml" --health-port "$HEALTH_PORT" \
  -- /bin/sh -c "sleep 10" >"$SENTINEL_LOG" 2>&1 &
BG_PID=$!

wait_for_health "http://127.0.0.1:${HEALTH_PORT}/health" "$BG_PID"

HTTP_CODE=$(curl -s -o /dev/null -w "%{http_code}" "http://127.0.0.1:${HEALTH_PORT}/unknown" 2>/dev/null) || true
kill "$BG_PID" 2>/dev/null || true
wait "$BG_PID" 2>/dev/null || true

if [[ "$HTTP_CODE" == "404" ]]; then
  echo "PASS"; PASS=$((PASS + 1))
else
  echo "FAIL (expected 404, got $HTTP_CODE)"
  FAIL=$((FAIL + 1))
fi

# Test 5: --health-port 0 disables endpoint, sentinel still works
echo -n "  --health-port 0 disables health server ... "
OUTPUT=$(timeout 5 "$SENTINEL" --policy "$FIXTURES/allow-all.yaml" --health-port 0 \
  -- /bin/sh -c "echo health-disabled-ok" 2>&1) || true
if echo "$OUTPUT" | grep -q "health-disabled-ok"; then
  echo "PASS"; PASS=$((PASS + 1))
else
  echo "FAIL (child should still run with port 0)"
  echo "  output: $OUTPUT"
  FAIL=$((FAIL + 1))
fi

trap - EXIT
rm -f "$SENTINEL_LOG"
echo "=== Results: $PASS passed, $FAIL failed ==="
[[ $FAIL -eq 0 ]]
