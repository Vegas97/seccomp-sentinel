#!/bin/sh
set -e

echo "=== BRINGING UP NETWORKING ==="
ip link set lo up
ip link set eth0 up
udhcpc -i eth0 -s /usr/share/udhcpc/default.script -q -n 2>/dev/null || true

echo "=== INSTALLING PACKAGES ==="
apk add --no-cache curl gcc musl-dev bash

echo "=== INSTALLING RUST ==="
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable
. /root/.cargo/env
rustup component add clippy rustfmt

echo "=== ENVIRONMENT ==="
uname -r
uname -m
rustc --version
ip addr show lo | head -3

echo "=== CONFIGURING LINKER ==="
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=gcc

echo "=== RUNNING TESTS ==="
cd /workspace
cargo test --all-targets --no-fail-fast 2>&1
TEST_EXIT=$?

echo "=== DONE ==="
exit $TEST_EXIT
