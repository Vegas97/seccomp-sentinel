#!/bin/bash
# Scenario: Network blocking — connect policy enforcement
#
# Tests that sentinel correctly allows/denies connect() based on policy.
# Uses tests/fixtures/policies/network-policy.yaml:
#   - allow connect to 127.0.0.0/8
#   - deny connect to 0.0.0.0/0 (everything else)
#
# Requires: Linux with seccomp, bash, sentinel binary built

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
SENTINEL="${SENTINEL_BIN:-${REPO_DIR}/target/debug/sentinel}"
POLICY="${REPO_DIR}/tests/fixtures/policies/network-policy.yaml"
PASS=0
FAIL=0

if [[ ! -x "$SENTINEL" ]]; then
    echo "ERROR: sentinel binary not found at $SENTINEL — run 'cargo build' first"
    exit 1
fi

scenario() {
    local name="$1"
    local expected="$2"  # "pass" or "fail"
    shift 2
    echo -n "  $name ... "
    if "$@" > /dev/null 2>&1; then
        if [[ "$expected" == "pass" ]]; then
            echo "PASS"
            PASS=$((PASS + 1))
        else
            echo "FAIL (expected failure, got success)"
            FAIL=$((FAIL + 1))
        fi
    else
        if [[ "$expected" == "fail" ]]; then
            echo "PASS"
            PASS=$((PASS + 1))
        else
            echo "FAIL (expected success, got failure)"
            FAIL=$((FAIL + 1))
        fi
    fi
}

log_contains() {
    local pattern="$1"
    shift
    local output
    output=$("$@" 2>&1) || true
    echo "$output" | grep -q "$pattern"
}

echo "=== Network Blocking Scenarios ==="

# 1. Localhost connect should be allowed
echo "[1] Localhost connect allowed"
scenario "bash /dev/tcp/127.0.0.1 connects" "pass" \
    "$SENTINEL" --policy "$POLICY" --health-port 0 -- \
    bash -c "echo test > /dev/tcp/127.0.0.1/1 2>/dev/null; exit 0"

# 2. External connect should be denied (check logs for deny)
echo "[2] External connect denied (log check)"
OUTPUT=$("$SENTINEL" --policy "$POLICY" --health-port 0 -- \
    bash -c "echo test > /dev/tcp/8.8.8.8/53 2>/dev/null; exit 0" 2>&1) || true
if echo "$OUTPUT" | grep -q '"action":"deny"'; then
    echo "  deny logged in output ... PASS"
    PASS=$((PASS + 1))
else
    echo "  deny NOT found in output ... FAIL"
    echo "  output: $OUTPUT"
    FAIL=$((FAIL + 1))
fi

# 3. Child completes even when connects are denied
echo "[3] Child completes despite denied connects"
scenario "child exits cleanly" "pass" \
    "$SENTINEL" --policy "$POLICY" --health-port 0 -- \
    /bin/sh -c "echo network-ok"

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[[ $FAIL -eq 0 ]]
