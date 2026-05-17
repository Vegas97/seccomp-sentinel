#!/usr/bin/env bash
# Single source of truth for all quality gates.
# Runs clippy, fmt, and tests inside a Linux container via Colima.
#
# Usage: ./scripts/test-linux.sh [--keep-vm] [extra cargo test args...]
#
# Safeguards:
#   - Uses a dedicated Colima profile (never touches Docker Desktop)
#   - --activate=false prevents hijacking the global Docker context
#   - --port-forwarder none avoids host port collisions
#   - Cleanup trap restores Docker context on exit
#
# First run starts the Colima VM (~30s). Subsequent runs reuse it.
# Stop with: colima stop --profile seccomp-sentinel-test

set -euo pipefail

# --- Flag parsing -----------------------------------------------------------

KEEP_VM=false
CARGO_ARGS=()
for arg in "$@"; do
    if [[ "$arg" == "--keep-vm" ]]; then
        KEEP_VM=true
    else
        CARGO_ARGS+=("$arg")
    fi
done

# --- Constants ---------------------------------------------------------------

PROFILE="seccomp-sentinel-test"
SOCKET="$HOME/.colima/${PROFILE}/docker.sock"
IMAGE="rust:slim"
TEST_TIMEOUT=600  # 10 minutes max for the test run

# Reserved port range for test fixtures (avoids collisions with other services).
# Not yet wired into test harness — here as documentation for future use.
SENTINEL_TEST_PORT_START=19100
SENTINEL_TEST_PORT_END=19110
export SENTINEL_TEST_PORT_START SENTINEL_TEST_PORT_END

# --- DOCKER_HOST guard -------------------------------------------------------

if [[ "${DOCKER_HOST:-}" == *"colima"* ]]; then
    echo "WARNING: DOCKER_HOST is set to a Colima socket ($DOCKER_HOST)." >&2
    echo "         Unsetting for this run to avoid cross-profile interference." >&2
    unset DOCKER_HOST
fi

# --- Detect host architecture ------------------------------------------------

HOST_ARCH="$(uname -m)"
case "$HOST_ARCH" in
  arm64|aarch64) COLIMA_ARCH="aarch64" ;;
  x86_64|amd64)  COLIMA_ARCH="x86_64" ;;
  *) echo "Unsupported host arch: $HOST_ARCH" >&2; exit 1 ;;
esac

# --- Stale VM warning --------------------------------------------------------

if colima status --profile "$PROFILE" &>/dev/null; then
    if [[ -S "$SOCKET" ]]; then
        SOCKET_MTIME=$(stat -f %m "$SOCKET")
        NOW=$(date +%s)
        AGE_SECS=$(( NOW - SOCKET_MTIME ))
        if (( AGE_SECS > 3600 )); then
            AGE_HOURS=$(( AGE_SECS / 3600 ))
            echo "WARNING: Colima VM '$PROFILE' socket is ${AGE_HOURS}h old." >&2
            echo "         Consider stopping it: colima stop --profile $PROFILE" >&2
        fi
    fi
fi

# --- Start Colima VM if not running ------------------------------------------

if ! colima status --profile "$PROFILE" &>/dev/null; then
    echo "Starting Colima profile '$PROFILE'..."
    colima start --profile "$PROFILE" \
        --cpu 4 --memory 4 --disk 20 \
        --arch "$COLIMA_ARCH" \
        --runtime docker \
        --port-forwarder none \
        --activate=false
    echo "Colima '$PROFILE' started."
fi

# --- Cleanup trap (set AFTER colima start succeeds) --------------------------

ORIGINAL_EXIT_CODE=0

cleanup() {
    ORIGINAL_EXIT_CODE=$?

    # Remove the Docker context created by Colima for this profile
    docker context rm "colima-${PROFILE}" 2>/dev/null || true

    # Safety net: restore Docker Desktop context if it exists
    if docker context inspect desktop-linux &>/dev/null 2>&1; then
        docker context use desktop-linux 2>/dev/null || true
    fi

    # Stop the VM unless --keep-vm was passed
    if [[ "$KEEP_VM" == false ]]; then
        echo "Stopping Colima profile '$PROFILE'..."
        colima stop --profile "$PROFILE" 2>/dev/null || true
    fi

    exit "$ORIGINAL_EXIT_CODE"
}

trap cleanup EXIT

# --- Scope Docker to Colima socket -------------------------------------------

export DOCKER_HOST="unix://${SOCKET}"

# Pull image if needed (only first time)
if ! docker image inspect "$IMAGE" &>/dev/null 2>&1; then
    echo "Pulling $IMAGE..."
    docker pull "$IMAGE"
fi

# --- Run quality gates -------------------------------------------------------

echo "Running all quality gates in Linux container..."
# Build on host mount (for disk space), but fix virtiofs execute bit issue
# by chmod'ing test binaries before running them.
docker run --rm \
    --privileged \
    -v "$(pwd):/workspace" \
    -w /workspace \
    -e CARGO_HOME=/workspace/target/.cargo-docker \
    -e CARGO_TARGET_DIR=/workspace/target/docker \
    -e TEST_TIMEOUT="$TEST_TIMEOUT" \
    "$IMAGE" \
    bash -c '
        set -euo pipefail

        echo "=== Installing clippy & rustfmt ==="
        rustup component add clippy rustfmt

        echo ""
        echo "=== Lint (cargo clippy) ==="
        cargo clippy --all-targets -- -D warnings

        echo ""
        echo "=== Format check (cargo fmt) ==="
        cargo fmt --check

        echo ""
        echo "=== Building tests ==="
        cargo test --all-targets --no-run

        echo ""
        echo "=== Fixing execute permissions on test binaries ==="
        find "$CARGO_TARGET_DIR/debug/deps" -type f ! -name "*.d" ! -name "*.rmeta" ! -name "*.rlib" -exec chmod +x {} +
        chmod +x "$CARGO_TARGET_DIR/debug/sentinel" 2>/dev/null || true

        echo ""
        echo "=== Tests (cargo test) ==="
        timeout "$TEST_TIMEOUT" cargo test --all-targets "$@"

        echo ""
        echo "=== Scenario tests ==="
        chmod +x tests/scenarios/*.sh
        SENTINEL_BIN="$CARGO_TARGET_DIR/debug/sentinel" \
            bash tests/scenarios/run-all.sh
    ' bash ${CARGO_ARGS[@]+"${CARGO_ARGS[@]}"}

echo ""
echo "All checks passed."
