#!/bin/bash
# Run all scenario tests.
#
# Usage: ./tests/scenarios/run-all.sh
#
# Requires: Linux with seccomp, sentinel binary built (cargo build)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
FAILED_SCENARIOS=()

echo "=========================================="
echo "  seccomp-sentinel Scenario Tests"
echo "=========================================="
echo ""

for script in "$SCRIPT_DIR"/*.sh; do
    [[ "$(basename "$script")" == "run-all.sh" ]] && continue
    [[ ! -x "$script" ]] && chmod +x "$script"

    name="$(basename "$script" .sh)"
    echo "--- $name ---"

    if bash "$script"; then
        echo ">>> $name: OK"
    else
        echo ">>> $name: FAILED"
        FAILED_SCENARIOS+=("$name")
    fi
    echo ""
done

echo "=========================================="
if [[ ${#FAILED_SCENARIOS[@]} -eq 0 ]]; then
    echo "  ALL SCENARIOS PASSED"
else
    echo "  FAILED: ${FAILED_SCENARIOS[*]}"
fi
echo "=========================================="

[[ ${#FAILED_SCENARIOS[@]} -eq 0 ]]
