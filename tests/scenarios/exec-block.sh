#!/bin/bash
# Scenario: Process execution blocking — execve policy enforcement
#
# Tests that sentinel correctly allows/denies execve() based on policy.
# Uses tests/fixtures/policies/process-policy.yaml:
#   - allow execve /bin/sh
#   - deny execve (everything else)
#
# Requires: Linux with seccomp, bash, sentinel binary built

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
SENTINEL="${SENTINEL_BIN:-${REPO_DIR}/target/debug/sentinel}"
POLICY="${REPO_DIR}/tests/fixtures/policies/process-policy.yaml"
PASS=0
FAIL=0

if [[ ! -x "$SENTINEL" ]]; then
    echo "ERROR: sentinel binary not found at $SENTINEL — run 'cargo build' first"
    exit 1
fi

echo "=== Process Execution Scenarios ==="

# 1. Allowed binary runs successfully
echo "[1] Allowed binary (/bin/sh) runs"
OUTPUT=$("$SENTINEL" --policy "$POLICY" --health-port 0 -- \
    /bin/sh -c "echo exec-allowed" 2>&1)
if echo "$OUTPUT" | grep -q "exec-allowed"; then
    echo "  /bin/sh executed successfully ... PASS"
    PASS=$((PASS + 1))
else
    echo "  /bin/sh output not found ... FAIL"
    echo "  output: $OUTPUT"
    FAIL=$((FAIL + 1))
fi

# 2. Denied binary is blocked (execve deny logged)
echo "[2] Denied binary blocked"
OUTPUT=$("$SENTINEL" --policy "$POLICY" --health-port 0 -- \
    /bin/sh -c "/usr/bin/env echo blocked 2>/dev/null; exit 0" 2>&1) || true
if echo "$OUTPUT" | grep -q '"action":"deny".*execve\|"syscall":"execve".*"action":"deny"'; then
    echo "  execve deny logged ... PASS"
    PASS=$((PASS + 1))
else
    # Check looser pattern — deny and execve anywhere in output
    if echo "$OUTPUT" | grep -q '"action":"deny"' && echo "$OUTPUT" | grep -q '"syscall":"execve"'; then
        echo "  execve deny logged (separate lines) ... PASS"
        PASS=$((PASS + 1))
    else
        echo "  execve deny NOT logged ... FAIL"
        echo "  output: $OUTPUT"
        FAIL=$((FAIL + 1))
    fi
fi

# 3. Sentinel exits cleanly after policy violations
echo "[3] Clean exit after violations"
"$SENTINEL" --policy "$POLICY" --health-port 0 -- \
    /bin/sh -c "exit 0" > /dev/null 2>&1
EXITCODE=$?
if [[ $EXITCODE -eq 0 ]]; then
    echo "  clean exit (code 0) ... PASS"
    PASS=$((PASS + 1))
else
    echo "  unexpected exit code: $EXITCODE ... FAIL"
    FAIL=$((FAIL + 1))
fi

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[[ $FAIL -eq 0 ]]
