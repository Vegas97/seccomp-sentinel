#!/bin/bash
# Scenario: Dry-run mode — logs without blocking
#
# Tests that sentinel dry-run mode logs policy decisions but doesn't
# actually block syscalls. Also tests `sentinel check` for policy validation.
#
# Requires: Linux with seccomp, bash, sentinel binary built

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
SENTINEL="${SENTINEL_BIN:-${REPO_DIR}/target/debug/sentinel}"
FIXTURES="${REPO_DIR}/tests/fixtures/policies"
PASS=0
FAIL=0

if [[ ! -x "$SENTINEL" ]]; then
    echo "ERROR: sentinel binary not found at $SENTINEL — run 'cargo build' first"
    exit 1
fi

echo "=== Dry-Run Scenarios ==="

# 1. Dry-run doesn't block — command succeeds even with deny-all policy
echo "[1] Dry-run doesn't block"
OUTPUT=$("$SENTINEL" --policy "$FIXTURES/deny-all.yaml" --health-port 0 dry-run \
    /bin/sh -c "echo dry-run-ok" 2>&1)
if echo "$OUTPUT" | grep -q "dry-run-ok"; then
    echo "  command ran despite deny-all ... PASS"
    PASS=$((PASS + 1))
else
    echo "  command was blocked in dry-run ... FAIL"
    echo "  output: $OUTPUT"
    FAIL=$((FAIL + 1))
fi

# 2. Dry-run produces log events
echo "[2] Dry-run logs events"
STDERR=$("$SENTINEL" --policy "$FIXTURES/dry-run-monitor.yaml" --health-port 0 dry-run \
    /bin/sh -c "echo logged" 2>&1 >/dev/null) || true
if echo "$STDERR" | grep -q '"event"'; then
    echo "  log events produced ... PASS"
    PASS=$((PASS + 1))
else
    echo "  no log events found ... FAIL"
    echo "  stderr: $STDERR"
    FAIL=$((FAIL + 1))
fi

echo ""
echo "=== Policy Check Scenarios ==="

# 3. Valid policy passes check
echo "[3] Valid policy passes check"
if "$SENTINEL" --policy "$FIXTURES/allow-all.yaml" check > /dev/null 2>&1; then
    echo "  allow-all.yaml valid ... PASS"
    PASS=$((PASS + 1))
else
    echo "  allow-all.yaml rejected ... FAIL"
    FAIL=$((FAIL + 1))
fi

# 4. Invalid policy fails check
echo "[4] Invalid policy fails check"
if "$SENTINEL" --policy "$FIXTURES/invalid-bad-cidr.yaml" check > /dev/null 2>&1; then
    echo "  invalid policy accepted ... FAIL"
    FAIL=$((FAIL + 1))
else
    echo "  invalid policy rejected ... PASS"
    PASS=$((PASS + 1))
fi

# 5. Invalid version fails check
echo "[5] Invalid version fails check"
if "$SENTINEL" --policy "$FIXTURES/invalid-bad-version.yaml" check > /dev/null 2>&1; then
    echo "  invalid version accepted ... FAIL"
    FAIL=$((FAIL + 1))
else
    echo "  invalid version rejected ... PASS"
    PASS=$((PASS + 1))
fi

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[[ $FAIL -eq 0 ]]
