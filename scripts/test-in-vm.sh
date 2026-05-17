#!/bin/bash
set -euo pipefail

# Run seccomp-sentinel test suite inside a krunvm microVM.
#
# Prerequisites:
#   - krunvm installed (~/.local/bin/krunvm)
#   - gvproxy installed (for loopback networking)
#
# Usage:
#   ./scripts/test-in-vm.sh              # full test suite
#   ./scripts/test-in-vm.sh --quick      # build + clippy + fmt (no tests)

REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
VM_NAME="sentinel-test-$$"
SOCK_PATH="/tmp/sentinel-net-$$.sock"
GVPROXY_PID=""
QUICK=false

[[ "${1:-}" == "--quick" ]] && QUICK=true

cleanup() {
    echo "--- Cleaning up ---"
    krunvm delete "$VM_NAME" 2>/dev/null || true
    if [[ -n "$GVPROXY_PID" ]]; then kill "$GVPROXY_PID" 2>/dev/null; fi
    rm -f "$SOCK_PATH"
}
trap cleanup EXIT

echo "=== Starting gvproxy ==="
rm -f "$SOCK_PATH"
gvproxy -listen-qemu "unix://$SOCK_PATH" -mtu 1500 > /tmp/gvproxy-sentinel-$$.log 2>&1 &
GVPROXY_PID=$!
for _ in {1..15}; do
    [[ -S "$SOCK_PATH" ]] && break
    sleep 1
done

if [[ ! -S "$SOCK_PATH" ]]; then
    echo "ERROR: gvproxy failed to create socket. Check /tmp/gvproxy-sentinel-$$.log"
    exit 1
fi

echo "=== Creating krunvm VM ==="
krunvm create alpine:3.19 \
    --name "$VM_NAME" \
    --cpus 4 \
    --mem 4096 \
    --net "$SOCK_PATH" \
    --mac 5a:94:ef:e4:99:01 \
    --volume "$REPO_DIR:/workspace"

if $QUICK; then
    echo "=== Quick mode: build + clippy + fmt (no tests) ==="
    krunvm start "$VM_NAME" -- /bin/sh /workspace/scripts/vm-bootstrap.sh
else
    echo "=== Running full test suite ==="
    krunvm start "$VM_NAME" -- /bin/sh /workspace/scripts/vm-test-net.sh
fi

echo "=== Done ==="
