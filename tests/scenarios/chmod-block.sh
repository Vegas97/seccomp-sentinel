#!/bin/bash
# Scenario: chmod/fchmodat blocking — fchmodat policy enforcement
#
# Tests that sentinel correctly denies fchmodat calls based on policy.
# Uses a policy that blanket-denies fchmodat.
#
# Requires: Linux with seccomp, sentinel binary built

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
SENTINEL="${SENTINEL_BIN:-${REPO_DIR}/target/debug/sentinel}"
FIXTURES="${REPO_DIR}/tests/fixtures/policies"
PASS=0
FAIL=0

echo "=== Scenario: chmod/fchmodat blocking ==="

if [[ ! -x "$SENTINEL" ]]; then
  echo "SKIP: sentinel binary not found at $SENTINEL"
  exit 0
fi

# Test 1: chmod denied and logged
echo -n "  chmod denied by fchmodat policy ... "
TESTFILE="/tmp/sentinel-chmod-test-$$"
OUTPUT=$(timeout 5 "$SENTINEL" --policy "$FIXTURES/deny-fchmodat.yaml" --health-port 0 \
  -- /bin/sh -c "touch $TESTFILE; chmod 755 $TESTFILE 2>/dev/null; echo chmod-done; rm -f $TESTFILE" 2>&1) || true
if echo "$OUTPUT" | grep -q '"action":"deny"' && echo "$OUTPUT" | grep -q '"syscall":"fchmodat"'; then
  echo "PASS"; PASS=$((PASS + 1))
else
  echo "FAIL (expected deny + fchmodat in logs)"
  echo "  output: $OUTPUT"
  FAIL=$((FAIL + 1))
fi

# Test 2: Child survives denied chmod
echo -n "  child survives denied chmod ... "
if echo "$OUTPUT" | grep -q "chmod-done"; then
  echo "PASS"; PASS=$((PASS + 1))
else
  echo "FAIL (child should continue after denied fchmodat)"
  echo "  output: $OUTPUT"
  FAIL=$((FAIL + 1))
fi

# Test 3: Multiple denied chmod operations don't corrupt state
echo -n "  multiple denied chmods don't corrupt state ... "
OUTPUT=$(timeout 5 "$SENTINEL" --policy "$FIXTURES/deny-fchmodat.yaml" --health-port 0 \
  -- /bin/sh -c "
    touch /tmp/sentinel-multi-chmod-$$
    chmod 755 /tmp/sentinel-multi-chmod-$$ 2>/dev/null
    chmod 644 /tmp/sentinel-multi-chmod-$$ 2>/dev/null
    chmod 600 /tmp/sentinel-multi-chmod-$$ 2>/dev/null
    echo still-running
    rm -f /tmp/sentinel-multi-chmod-$$
  " 2>&1) || true
if echo "$OUTPUT" | grep -q "still-running"; then
  echo "PASS"; PASS=$((PASS + 1))
else
  echo "FAIL (child should survive multiple denied chmods)"
  echo "  output: $OUTPUT"
  FAIL=$((FAIL + 1))
fi

echo "=== Results: $PASS passed, $FAIL failed ==="
[[ $FAIL -eq 0 ]]
