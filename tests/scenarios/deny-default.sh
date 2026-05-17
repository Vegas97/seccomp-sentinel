#!/bin/bash
# Scenario: Deny-default enforcement — BPF filter regression test
#
# Verifies that policies with default_action: deny work correctly.
# The BPF filter must ALLOW non-monitored syscalls (read, write, mmap, brk,
# exit_group) regardless of the policy's default_action. The default_action
# is enforced in userspace only for monitored syscalls that don't match a rule.
#
# Regression: Previously, the BPF filter mapped default_action: deny to
# SECCOMP_RET_ERRNO(EPERM) for ALL non-monitored syscalls, creating an
# undead child that could never exit.
#
# Requires: Linux with seccomp, sentinel binary built

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
SENTINEL="${SENTINEL_BIN:-${REPO_DIR}/target/debug/sentinel}"
FIXTURES="${REPO_DIR}/tests/fixtures/policies"
PASS=0
FAIL=0

echo "=== Scenario: deny-default enforcement ==="

if [[ ! -x "$SENTINEL" ]]; then
  echo "SKIP: sentinel binary not found at $SENTINEL"
  exit 0
fi

# Test 1: deny-all policy (no rules) — child runs freely
echo -n "  deny-all policy, child runs and exits ... "
OUTPUT=$(timeout 5 "$SENTINEL" --policy "$FIXTURES/deny-all.yaml" --health-port 0 \
  -- /bin/sh -c "echo deny-all-ok" 2>&1) || true
if echo "$OUTPUT" | grep -q "deny-all-ok"; then
  echo "PASS"; PASS=$((PASS + 1))
else
  echo "FAIL (expected 'deny-all-ok' in output)"
  echo "  output: $OUTPUT"
  FAIL=$((FAIL + 1))
fi

# Test 2: deny-default-shell policy — child produces output
# Uses a deny-default policy that allows /bin/sh (unlike production-strict
# which only allows /usr/local/bin/bun). Proves non-monitored syscalls
# (read, write, mmap, brk) pass through the BPF filter.
echo -n "  deny-default-shell policy, child runs ... "
OUTPUT=$(timeout 5 "$SENTINEL" --policy "$FIXTURES/deny-default-shell.yaml" --health-port 0 \
  -- /bin/sh -c "echo alive" 2>&1) || true
if echo "$OUTPUT" | grep -q "alive"; then
  echo "PASS"; PASS=$((PASS + 1))
else
  echo "FAIL (expected 'alive' in output)"
  echo "  output: $OUTPUT"
  FAIL=$((FAIL + 1))
fi

# Test 3: production-strict policy — /bin/sh denied and logged
# production-strict only allows /usr/local/bin/bun, so /bin/sh is denied.
echo -n "  production-strict policy, /bin/sh denied ... "
OUTPUT=$(timeout 5 "$SENTINEL" --policy "$FIXTURES/production-strict.yaml" --health-port 0 \
  -- /bin/sh -c "echo should-not-appear" 2>&1) || true
if echo "$OUTPUT" | grep -q '"action":"deny"' && echo "$OUTPUT" | grep -q '"syscall":"execve"'; then
  echo "PASS"; PASS=$((PASS + 1))
else
  echo "FAIL (expected deny + execve in logs)"
  echo "  output: $OUTPUT"
  FAIL=$((FAIL + 1))
fi

# Test 4: deny-default-shell policy — exit code propagated
echo -n "  deny-default-shell policy, exit code 42 propagated ... "
timeout 5 "$SENTINEL" --policy "$FIXTURES/deny-default-shell.yaml" --health-port 0 \
  -- /bin/sh -c "exit 42" >/dev/null 2>&1
CODE=$?
if [[ $CODE -eq 42 ]]; then
  echo "PASS"; PASS=$((PASS + 1))
else
  echo "FAIL (expected exit 42, got $CODE)"
  FAIL=$((FAIL + 1))
fi

echo "=== Results: $PASS passed, $FAIL failed ==="
[[ $FAIL -eq 0 ]]
