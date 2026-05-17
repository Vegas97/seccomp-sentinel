#!/bin/bash
# Scenario: Multi-syscall interaction — realistic app simulation
#
# Tests that sentinel handles multiple syscall types in a single session:
# exec + file I/O + mixed allow/deny decisions. Uses deny-default-shell.yaml
# (default_action: deny, allows /bin/sh + /tmp/*, denies /etc/shadow).
#
# Requires: Linux with seccomp, sentinel binary built

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
SENTINEL="${SENTINEL_BIN:-${REPO_DIR}/target/debug/sentinel}"
FIXTURES="${REPO_DIR}/tests/fixtures/policies"
PASS=0
FAIL=0

echo "=== Scenario: multi-syscall interaction ==="

if [[ ! -x "$SENTINEL" ]]; then
  echo "SKIP: sentinel binary not found at $SENTINEL"
  exit 0
fi

# Test 1: Real app simulation — write, read, cleanup
echo -n "  file write + read + cleanup in /tmp ... "
OUTPUT=$(timeout 5 "$SENTINEL" --policy "$FIXTURES/deny-default-shell.yaml" --health-port 0 \
  -- /bin/sh -c "echo payload > /tmp/sentinel-multi-$$; cat /tmp/sentinel-multi-$$; rm -f /tmp/sentinel-multi-$$; echo multi-ok" 2>&1) || true
if [[ "$OUTPUT" == *payload* ]] && [[ "$OUTPUT" == *multi-ok* ]]; then
  echo "PASS"; PASS=$((PASS + 1))
else
  echo "FAIL (expected payload + multi-ok)"
  echo "  output: $OUTPUT"
  FAIL=$((FAIL + 1))
fi

# Test 2: Mixed allow/deny — child survives denied operations
echo -n "  child survives denied operations ... "
OUTPUT=$(timeout 5 "$SENTINEL" --policy "$FIXTURES/deny-default-shell.yaml" --health-port 0 \
  -- /bin/sh -c "echo allowed-op; cat /etc/shadow 2>/dev/null; echo survived" 2>&1) || true
if [[ "$OUTPUT" == *survived* ]]; then
  echo "PASS"; PASS=$((PASS + 1))
else
  echo "FAIL (child should survive denied openat)"
  echo "  output: $OUTPUT"
  FAIL=$((FAIL + 1))
fi

# Test 3: Deny events are logged for denied operations
# NOTE: Intentionally checks $OUTPUT from Test 2 — same run triggered both the
# "child survives" behavior (Test 2) and the deny log entries checked here.
echo -n "  deny events logged in mixed session ... "
if [[ "$OUTPUT" == *'"action":"deny"'* ]]; then
  echo "PASS"; PASS=$((PASS + 1))
else
  echo "FAIL (expected deny events in logs)"
  echo "  output: $OUTPUT"
  FAIL=$((FAIL + 1))
fi

# Test 4: Policy decision events present
echo -n "  policy_decision events logged ... "
OUTPUT=$(timeout 5 "$SENTINEL" --policy "$FIXTURES/deny-default-shell.yaml" --health-port 0 \
  -- /bin/sh -c "echo hello" 2>&1) || true
DECISIONS=$(echo "$OUTPUT" | grep -c '"event":"policy_decision"' || true)
if [[ $DECISIONS -ge 1 ]]; then
  echo "PASS ($DECISIONS decisions)"; PASS=$((PASS + 1))
else
  echo "FAIL (expected at least 1 policy_decision event)"
  echo "  output: $OUTPUT"
  FAIL=$((FAIL + 1))
fi

# Test 5: Startup and shutdown events present in multi-syscall session
# NOTE: Intentionally checks $OUTPUT from Test 4 — same run produced both the
# policy_decision events (Test 4) and the startup/shutdown events checked here.
echo -n "  startup + shutdown events in session ... "
HAS_STARTUP=$(echo "$OUTPUT" | grep -c '"event":"startup"' || true)
HAS_SHUTDOWN=$(echo "$OUTPUT" | grep -c '"event":"shutdown"' || true)
if [[ $HAS_STARTUP -ge 1 ]] && [[ $HAS_SHUTDOWN -ge 1 ]]; then
  echo "PASS"; PASS=$((PASS + 1))
else
  echo "FAIL (startup=$HAS_STARTUP, shutdown=$HAS_SHUTDOWN)"
  FAIL=$((FAIL + 1))
fi

# Test 6: Multiple denied operations don't corrupt supervisor state
echo -n "  multiple denials don't corrupt state ... "
OUTPUT=$(timeout 5 "$SENTINEL" --policy "$FIXTURES/deny-default-shell.yaml" --health-port 0 \
  -- /bin/sh -c "
    cat /etc/shadow >/dev/null 2>&1
    cat /etc/shadow >/dev/null 2>&1
    cat /etc/shadow >/dev/null 2>&1
    echo still-running
  " 2>&1) || true
if [[ "$OUTPUT" == *still-running* ]]; then
  echo "PASS"; PASS=$((PASS + 1))
else
  echo "FAIL (child should survive multiple denials)"
  echo "  output: $OUTPUT"
  FAIL=$((FAIL + 1))
fi

# Test 7: Denied execve in child doesn't kill parent session
echo -n "  denied child exec doesn't kill session ... "
OUTPUT=$(timeout 5 "$SENTINEL" --policy "$FIXTURES/deny-default-shell.yaml" --health-port 0 \
  -- /bin/sh -c "/usr/bin/whoami 2>/dev/null; /usr/bin/id 2>/dev/null; echo exec-survived" 2>&1) || true
if [[ "$OUTPUT" == *exec-survived* ]]; then
  echo "PASS"; PASS=$((PASS + 1))
else
  echo "FAIL (child should survive denied execve)"
  echo "  output: $OUTPUT"
  FAIL=$((FAIL + 1))
fi

echo "=== Results: $PASS passed, $FAIL failed ==="
[[ $FAIL -eq 0 ]]
