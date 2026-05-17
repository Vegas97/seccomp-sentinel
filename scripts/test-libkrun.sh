#!/usr/bin/env bash
# Validates the sentinel binary inside a libkrun microVM.
#
# Prerequisites:
#   - zig installed (brew install zig)
#   - cargo-zigbuild installed (cargo install cargo-zigbuild)
#   - libkrun + krun CLI (for VM test; --build-only skips this)
#
# Usage: ./scripts/test-libkrun.sh [--build-only]
#
# This script:
#   1. Cross-compiles sentinel as a static musl binary
#   2. Creates a minimal test rootfs with sentinel + test policy
#   3. Launches a libkrun microVM
#   4. Runs sentinel --policy test.yaml -- /bin/echo "hello"
#   5. Verifies the exit code and JSON log output

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
BUILD_DIR="$PROJECT_DIR/target/libkrun-test"
ROOTFS_DIR="$BUILD_DIR/rootfs"

# Detect host architecture
HOST_ARCH="$(uname -m)"
case "$HOST_ARCH" in
  arm64|aarch64) TARGET="aarch64-unknown-linux-musl" ;;
  x86_64|amd64)  TARGET="x86_64-unknown-linux-musl" ;;
  *) echo "Unsupported host arch: $HOST_ARCH" >&2; exit 1 ;;
esac

echo "=== Building sentinel for $TARGET ==="
cd "$PROJECT_DIR"

# Build release binary via cargo-zigbuild (zig-based cross-compilation)
cargo zigbuild --release --locked --target "$TARGET"

BINARY="$PROJECT_DIR/target/$TARGET/release/sentinel"
if [ ! -f "$BINARY" ]; then
    echo "ERROR: Binary not found at $BINARY" >&2
    exit 1
fi

echo "Binary size: $(du -h "$BINARY" | cut -f1)"
echo "Binary type: $(file "$BINARY")"

if [ "${1:-}" = "--build-only" ]; then
    echo "Build-only mode. Skipping VM test."
    exit 0
fi

# Check for krun
if ! command -v krun &>/dev/null; then
    echo "WARNING: krun not found. Install libkrun to run VM tests."
    echo "  brew install libkrun  (macOS)"
    echo "  cargo install krun    (from source)"
    echo ""
    echo "Skipping VM test. Binary built successfully at: $BINARY"
    exit 0
fi

echo ""
echo "=== Preparing test rootfs ==="
mkdir -p "$ROOTFS_DIR"/{bin,usr/local/bin,app,etc}

# Copy sentinel binary
cp "$BINARY" "$ROOTFS_DIR/usr/local/bin/sentinel"

# Copy test policy
cp "$PROJECT_DIR/tests/fixtures/policies/production-strict.yaml" \
   "$ROOTFS_DIR/etc/sentinel-policy.yaml"

# Create a minimal test script
cat > "$ROOTFS_DIR/app/test.sh" << 'TESTEOF'
#!/bin/sh
echo "sentinel-test: hello from inside libkrun VM"
echo "sentinel-test: PID=$$"
echo "sentinel-test: uname=$(uname -a)"
exit 0
TESTEOF
chmod +x "$ROOTFS_DIR/app/test.sh"

echo ""
echo "=== Launching libkrun VM ==="
echo "Command: sentinel --policy /etc/sentinel-policy.yaml -- /bin/sh /app/test.sh"

# Run sentinel inside the VM
# krun launches a microVM with the given rootfs and runs the command as PID 1
LOGS=$(mktemp)
EXIT_CODE=0
krun \
    --rootfs "$ROOTFS_DIR" \
    --cmd "/usr/local/bin/sentinel --policy /etc/sentinel-policy.yaml -- /bin/sh /app/test.sh" \
    2>"$LOGS" || EXIT_CODE=$?

echo ""
echo "=== Results ==="
echo "Exit code: $EXIT_CODE"

if [ -s "$LOGS" ]; then
    echo ""
    echo "=== Sentinel logs ==="
    cat "$LOGS"

    # Verify JSON log format
    if python3 -c "
import json, sys
valid = 0
for line in open('$LOGS'):
    line = line.strip()
    if not line:
        continue
    try:
        obj = json.loads(line)
        valid += 1
    except json.JSONDecodeError:
        pass
print(f'Valid JSON log lines: {valid}')
sys.exit(0 if valid > 0 else 1)
" 2>/dev/null; then
        echo "JSON log format: VALID"
    else
        echo "WARNING: Could not validate JSON log format"
    fi
fi

rm -f "$LOGS"

if [ "$EXIT_CODE" -eq 0 ]; then
    echo ""
    echo "libkrun VM test PASSED"
else
    echo ""
    echo "libkrun VM test FAILED (exit code: $EXIT_CODE)"
    echo "This may be expected if /bin/sh is denied by the policy."
    echo "Check the logs above for sentinel enforcement decisions."
fi

exit "$EXIT_CODE"
