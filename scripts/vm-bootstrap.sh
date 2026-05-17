#!/bin/sh
set -e

echo "=== INSTALLING PACKAGES ==="
apk add --no-cache curl gcc musl-dev bash

echo "=== INSTALLING RUST ==="
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable
. /root/.cargo/env
rustup component add clippy rustfmt

echo "=== RUST VERSION ==="
rustc --version
cargo --version

echo "=== CONFIGURING LINKER ==="
# Override .cargo/config.toml cross-compile linker with native gcc
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=gcc

echo "=== BUILDING ==="
cd /workspace
cargo build 2>&1

echo "=== CLIPPY ==="
cargo clippy --all-targets -- -D warnings 2>&1

echo "=== FMT CHECK ==="
cargo fmt --check 2>&1

echo "=== ALL CHECKS PASSED ==="
