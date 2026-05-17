#!/bin/bash
# Scenario: AlertMode + Action::Log behavior coverage
#
# Locks the contract that downstream consumers depend on:
#   - AlertMode::All        posts policy_decision events with action=log
#   - AlertMode::Violations does NOT post on Log (only deny/kill events)
#   - AlertMode::Off        does not post anything
#
# Requires: Linux with seccomp, python3, sentinel binary built.
# python3 is auto-installed via apt-get if missing in a Debian-like container.

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
SENTINEL="${SENTINEL_BIN:-${REPO_DIR}/target/debug/sentinel}"
FIXTURES="${REPO_DIR}/tests/fixtures/policies"
HELPERS="${SCRIPT_DIR}/helpers"
RECEIVER="${HELPERS}/log-receiver.py"

PASS=0
FAIL=0

# State held across tests for the cleanup trap.
RECEIVER_PID=""
SENTINEL_PID=""
CAPTURE_FILE=""
SENTINEL_LOG=""

echo "=== Scenario: alert-log-mode ==="

# --- Tooling guards ---------------------------------------------------------

if [[ ! -x "$SENTINEL" ]]; then
  echo "SKIP: sentinel binary not found at $SENTINEL"
  exit 0
fi

if [[ ! -f "$RECEIVER" ]]; then
  echo "FAIL: receiver helper missing at $RECEIVER"
  exit 1
fi

ensure_deps() {
  local missing=""
  command -v python3 &>/dev/null || missing="$missing python3"
  command -v curl &>/dev/null || missing="$missing curl"
  if [[ -z "$missing" ]]; then return 0; fi
  if command -v apt-get &>/dev/null; then
    DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null 2>&1 || true
    # shellcheck disable=SC2086
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq $missing >/dev/null 2>&1 || true
  fi
  command -v python3 &>/dev/null && command -v curl &>/dev/null
}

if ! ensure_deps; then
  echo "SKIP: python3 and/or curl unavailable and could not be installed"
  exit 0
fi

# --- Helpers ----------------------------------------------------------------

# Poll a URL with GET until it responds 200 or the receiver process dies.
# Args: URL PID
wait_for_port() {
  local url="$1"
  local pid="$2"
  for _ in $(seq 1 20); do
    if ! kill -0 "$pid" 2>/dev/null; then
      return 1
    fi
    if curl -s -o /dev/null --max-time 1 "$url" 2>/dev/null; then
      return 0
    fi
    sleep 0.5
  done
  return 1
}

# Poll until a file has at least MIN non-empty lines (max ~10s).
# Args: FILE MIN
wait_for_lines() {
  local file="$1"
  local min="$2"
  for _ in $(seq 1 20); do
    local n
    n=$(grep -c . "$file" 2>/dev/null || true)
    n="${n:-0}"
    if [[ "$n" -ge "$min" ]]; then
      return 0
    fi
    sleep 0.5
  done
  return 1
}

cleanup() {
  [[ -n "$SENTINEL_PID" ]] && kill "$SENTINEL_PID" 2>/dev/null && wait "$SENTINEL_PID" 2>/dev/null
  [[ -n "$RECEIVER_PID" ]] && kill "$RECEIVER_PID" 2>/dev/null && wait "$RECEIVER_PID" 2>/dev/null
  [[ -n "$CAPTURE_FILE" ]] && rm -f "$CAPTURE_FILE"
  [[ -n "$SENTINEL_LOG" ]] && rm -f "$SENTINEL_LOG"
  SENTINEL_PID=""
  RECEIVER_PID=""
  CAPTURE_FILE=""
  SENTINEL_LOG=""
}
trap cleanup EXIT

# Run sentinel under the given alert mode against the log-mode-monitor policy
# and a child that triggers the openat /etc/hosts log rule. Sets
# RECEIVER_PID / SENTINEL_PID / CAPTURE_FILE / SENTINEL_LOG globals.
#
# Child sleeps 1s after the trigger to give sentinel time to flush the alert
# batch (100ms batch window + HTTP round-trip) before exiting. See
# src/alert/client.rs:21 for the batch window constant.
#
# Args: MODE PORT
start_sentinel_run() {
  local mode="$1"
  local port="$2"

  CAPTURE_FILE=$(mktemp /tmp/alert-capture-XXXXXX)
  SENTINEL_LOG=$(mktemp /tmp/sentinel-alert-XXXXXX.log)

  python3 "$RECEIVER" "$port" "$CAPTURE_FILE" &
  RECEIVER_PID=$!

  if ! wait_for_port "http://127.0.0.1:${port}/" "$RECEIVER_PID"; then
    return 1
  fi

  "$SENTINEL" \
    --policy "$FIXTURES/log-mode-monitor.yaml" \
    --alert-url "http://127.0.0.1:${port}/" \
    --alert-mode "$mode" \
    -- /bin/sh -c "cat /etc/hosts > /dev/null; sleep 1" \
    >"$SENTINEL_LOG" 2>&1 &
  SENTINEL_PID=$!
  wait "$SENTINEL_PID"
  local rc=$?
  SENTINEL_PID=""
  if [[ "$rc" -ne 0 ]]; then
    return 2
  fi
  return 0
}

tear_down_run() {
  if [[ -n "$RECEIVER_PID" ]]; then
    kill "$RECEIVER_PID" 2>/dev/null
    wait "$RECEIVER_PID" 2>/dev/null
    RECEIVER_PID=""
  fi
  rm -f "$CAPTURE_FILE" "$SENTINEL_LOG"
  CAPTURE_FILE=""
  SENTINEL_LOG=""
}

# --- Test 1: AlertMode::All emits Log POSTs ---------------------------------

echo -n "  AlertMode::All emits POSTs for Action::Log ... "

start_sentinel_run all 19100
case $? in
  0)
    if wait_for_lines "$CAPTURE_FILE" 1; then
      if python3 - "$CAPTURE_FILE" <<'PYEOF' >/dev/null 2>&1
import json, sys
with open(sys.argv[1], "rb") as f:
    line = f.readline().rstrip(b"\n")
data = json.loads(line)
assert isinstance(data, list), "body should be JSON array"
assert len(data) > 0, "array should be non-empty"
matches = [e for e in data
           if e.get("event") == "policy_decision" and e.get("action") == "log"]
assert matches, "expected at least one policy_decision with action=log"
PYEOF
      then
        echo "PASS"; PASS=$((PASS + 1))
      else
        echo "FAIL (body shape did not match)"
        echo "  capture: $(head -1 "$CAPTURE_FILE" 2>/dev/null | head -c 400)"
        FAIL=$((FAIL + 1))
      fi
    else
      echo "FAIL (no POSTs received within 10s)"
      echo "  sentinel log: $(tail -5 "$SENTINEL_LOG" 2>/dev/null)"
      FAIL=$((FAIL + 1))
    fi
    ;;
  1)
    echo "FAIL (receiver did not start on port 19100)"
    FAIL=$((FAIL + 1))
    ;;
  2)
    echo "FAIL (sentinel exited non-zero)"
    echo "  sentinel log: $(tail -10 "$SENTINEL_LOG" 2>/dev/null)"
    FAIL=$((FAIL + 1))
    ;;
esac
tear_down_run

# --- Test 2: AlertMode::Violations does NOT post on Log ---------------------

echo -n "  AlertMode::Violations does NOT post on Action::Log ... "

start_sentinel_run violations 19101
case $? in
  0)
    # Absence assertion: settle generously, then check capture is empty.
    sleep 1.5
    N=$(grep -c . "$CAPTURE_FILE" 2>/dev/null || true)
    N="${N:-0}"
    if [[ "$N" -eq 0 ]]; then
      echo "PASS"; PASS=$((PASS + 1))
    else
      echo "FAIL (expected 0 POSTs, got $N)"
      echo "  capture: $(head -1 "$CAPTURE_FILE" 2>/dev/null | head -c 400)"
      FAIL=$((FAIL + 1))
    fi
    ;;
  1)
    echo "FAIL (receiver did not start on port 19101)"
    FAIL=$((FAIL + 1))
    ;;
  2)
    echo "FAIL (sentinel exited non-zero)"
    echo "  sentinel log: $(tail -10 "$SENTINEL_LOG" 2>/dev/null)"
    FAIL=$((FAIL + 1))
    ;;
esac
tear_down_run

# --- Test 3: AlertMode::Off does not emit anything --------------------------

echo -n "  AlertMode::Off does not emit any POSTs ... "

start_sentinel_run off 19102
case $? in
  0)
    sleep 1.5
    N=$(grep -c . "$CAPTURE_FILE" 2>/dev/null || true)
    N="${N:-0}"
    if [[ "$N" -eq 0 ]]; then
      echo "PASS"; PASS=$((PASS + 1))
    else
      echo "FAIL (expected 0 POSTs, got $N)"
      echo "  capture: $(head -1 "$CAPTURE_FILE" 2>/dev/null | head -c 400)"
      FAIL=$((FAIL + 1))
    fi
    ;;
  1)
    echo "FAIL (receiver did not start on port 19102)"
    FAIL=$((FAIL + 1))
    ;;
  2)
    echo "FAIL (sentinel exited non-zero)"
    echo "  sentinel log: $(tail -10 "$SENTINEL_LOG" 2>/dev/null)"
    FAIL=$((FAIL + 1))
    ;;
esac
tear_down_run

trap - EXIT
echo "=== Results: $PASS passed, $FAIL failed ==="
[[ $FAIL -eq 0 ]]
