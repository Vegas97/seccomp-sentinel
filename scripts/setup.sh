#!/usr/bin/env bash
# Post-clone setup for seccomp-sentinel.
# Run once after cloning: ./scripts/setup.sh
#
# What it does:
#   1. Points git hooks to .githooks/ (core.hooksPath)
#   2. Builds the project
#   3. Runs macOS-compatible tests (pure logic only)
#   4. Runs full Linux test suite via Colima container

set -euo pipefail

REPO_ROOT="$(git rev-parse --show-toplevel)"
cd "$REPO_ROOT"

echo "=== Conductor Environment ==="
echo "CONDUCTOR_WORKSPACE_NAME  = ${CONDUCTOR_WORKSPACE_NAME:-<not set>}"
echo "CONDUCTOR_WORKSPACE_PATH  = ${CONDUCTOR_WORKSPACE_PATH:-<not set>}"
echo "CONDUCTOR_ROOT_PATH       = ${CONDUCTOR_ROOT_PATH:-<not set>}"
echo "CONDUCTOR_DEFAULT_BRANCH  = ${CONDUCTOR_DEFAULT_BRANCH:-<not set>}"
echo "CONDUCTOR_PORT            = ${CONDUCTOR_PORT:-<not set>}"
echo ""

# --- Configure git hooks ---
git config core.hooksPath .githooks/
chmod +x .githooks/*
printf "Git hooks configured (core.hooksPath = .githooks/)\n"

echo ""
echo "=== Running all quality gates ==="
./scripts/test-all.sh

echo ""
echo "Setup complete. Git hooks are active."
