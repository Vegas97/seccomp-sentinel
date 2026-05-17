#!/usr/bin/env bash
# Run all quality gates: macOS build + tests, then full Linux suite.
#
# Usage: ./scripts/test-all.sh [extra cargo test args...]
#
# This is the single source of truth for "does everything pass?".
# Called by: .githooks/pre-push, scripts/setup.sh

set -uo pipefail

REPO_ROOT="$(git rev-parse --show-toplevel)"

# Colors
GREEN='\033[0;32m'
RED='\033[0;31m'
BOLD='\033[1m'
RESET='\033[0m'

# Track results: gate_name=0 (pass) or 1 (fail)
declare -a GATE_NAMES=()
declare -a GATE_RESULTS=()
EXIT_CODE=0

run_gate() {
    local name="$1"
    shift
    GATE_NAMES+=("$name")

    echo ""
    echo "=== $name ==="
    if "$@"; then
        GATE_RESULTS+=(0)
    else
        GATE_RESULTS+=(1)
        EXIT_CODE=1
    fi
}

# --- Quality gates ---
run_gate "macOS build"          cargo build
run_gate "macOS tests"          cargo test --all-targets "$@"
run_gate "Linux suite (Colima)" "$REPO_ROOT/scripts/test-linux.sh" "$@"

# --- Summary table ---
echo ""
echo ""
printf "${BOLD}%-30s %s${RESET}\n" "Quality Gate" "Result"
printf "%-30s %s\n"               "------------------------------" "------"

for i in "${!GATE_NAMES[@]}"; do
    if [[ "${GATE_RESULTS[$i]}" -eq 0 ]]; then
        status="${GREEN}PASS${RESET}"
    else
        status="${RED}FAIL${RESET}"
    fi
    printf "%-30s ${status}\n" "${GATE_NAMES[$i]}"
done

echo ""
if [[ "$EXIT_CODE" -eq 0 ]]; then
    printf "${GREEN}${BOLD}All quality gates passed.${RESET}\n"
else
    printf "${RED}${BOLD}Some quality gates failed.${RESET}\n"
fi

exit "$EXIT_CODE"
