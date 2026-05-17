#!/bin/bash
# Scenario: File access control — openat policy enforcement
#
# Tests that sentinel correctly allows/denies file access based on policy.
# Uses deny-default-shell.yaml: allows /app/*, /tmp/*, denies /etc/shadow etc.
#
# Requires: Linux with seccomp, sentinel binary built

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
SENTINEL="${SENTINEL_BIN:-${REPO_DIR}/target/debug/sentinel}"
FIXTURES="${REPO_DIR}/tests/fixtures/policies"
PASS=0
FAIL=0

echo "=== Scenario: file access control ==="

if [[ ! -x "$SENTINEL" ]]; then
  echo "SKIP: sentinel binary not found at $SENTINEL"
  exit 0
fi

# Test 1: /tmp path allowed — write and read back
echo -n "  /tmp file access allowed ... "
OUTPUT=$(timeout 5 "$SENTINEL" --policy "$FIXTURES/deny-default-shell.yaml" --health-port 0 \
  -- /bin/sh -c "echo testdata > /tmp/sentinel-test-$$; cat /tmp/sentinel-test-$$; rm -f /tmp/sentinel-test-$$" 2>&1) || true
if echo "$OUTPUT" | grep -q "testdata"; then
  echo "PASS"; PASS=$((PASS + 1))
else
  echo "FAIL (expected 'testdata' in output)"
  echo "  output: $OUTPUT"
  FAIL=$((FAIL + 1))
fi

# Test 2: /etc/shadow access denied and logged
echo -n "  /etc/shadow access denied ... "
OUTPUT=$(timeout 5 "$SENTINEL" --policy "$FIXTURES/deny-default-shell.yaml" --health-port 0 \
  -- /bin/sh -c "cat /etc/shadow 2>/dev/null; echo file-test-done" 2>&1) || true
if echo "$OUTPUT" | grep -q '"action":"deny"' && echo "$OUTPUT" | grep -q '"syscall":"openat"'; then
  echo "PASS"; PASS=$((PASS + 1))
else
  echo "FAIL (expected deny + openat in logs)"
  echo "  output: $OUTPUT"
  FAIL=$((FAIL + 1))
fi

# Test 3: Denied file access doesn't kill child
echo -n "  child survives denied file access ... "
if echo "$OUTPUT" | grep -q "file-test-done"; then
  echo "PASS"; PASS=$((PASS + 1))
else
  echo "FAIL (child should continue after denied openat)"
  FAIL=$((FAIL + 1))
fi

# Test 4: Multiple file operations in sequence
echo -n "  multiple file ops — allowed then denied ... "
OUTPUT=$(timeout 5 "$SENTINEL" --policy "$FIXTURES/deny-default-shell.yaml" --health-port 0 \
  -- /bin/sh -c "echo data > /tmp/multi-$$; cat /etc/shadow 2>/dev/null; cat /tmp/multi-$$; rm -f /tmp/multi-$$; echo multi-done" 2>&1) || true
if echo "$OUTPUT" | grep -q "data" \
  && echo "$OUTPUT" | grep -q "multi-done" \
  && echo "$OUTPUT" | grep -q '"action":"deny"' \
  && echo "$OUTPUT" | grep -q '"syscall":"openat"'; then
  echo "PASS"; PASS=$((PASS + 1))
else
  echo "FAIL (expected data, multi-done, and deny/openat log)"
  echo "  output: $OUTPUT"
  FAIL=$((FAIL + 1))
fi

echo "=== Results: $PASS passed, $FAIL failed ==="
[[ $FAIL -eq 0 ]]
