#!/bin/sh
set -e

echo "=== INSTALLING PACKAGES ==="
apk add --no-cache curl gcc musl-dev

echo "=== INSTALLING RUST ==="
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable
. /root/.cargo/env
rustup component add clippy rustfmt

echo "=== ENVIRONMENT ==="
uname -r
uname -m
rustc --version

echo "=== CONFIGURING LINKER ==="
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=gcc

echo "=== RUNNING TESTS ==="
cd /workspace
cargo test --all-targets --no-fail-fast 2>&1
TEST_EXIT=$?

echo "=== DONE ==="
exit $TEST_EXIT
