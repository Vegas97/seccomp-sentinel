# seccomp-sentinel

> ⚠️ **Pre-1.0 — API & behaviour UNSTABLE. No support/SLA.**
> Syscall-killing enforcer; audit before use.

Lightweight seccomp notify enforcement daemon for Linux. Intercepts syscalls
via `SECCOMP_RET_USER_NOTIF` and enforces policy decisions (allow/deny/kill)
from userspace.

## Quick Start

After cloning, run the setup script:

```bash
git clone git@github.com:Vegas97/seccomp-sentinel.git
cd seccomp-sentinel
./scripts/setup.sh
```

This will:

- Configure git hooks (pre-push quality gate)
- Build the project
- Run all tests (macOS + Linux via Colima)

You can run `./scripts/setup.sh` multiple times safely — it's fully idempotent.

## Prerequisites

- **Rust** (stable channel) — install via [rustup](https://rustup.rs)
- **Colima** — required for Linux tests on macOS (`brew install colima`)
- **Docker CLI** — comes with Colima (`brew install docker`)
- **zig** — for cross-compiling static musl binaries (`brew install zig`)
- **cargo-zigbuild** — Rust cross-compilation via zig (`cargo install cargo-zigbuild`)

## Commands

| Command | What it does |
|---------|-------------|
| `./scripts/setup.sh` | Full setup: hooks + build + all tests |
| `./scripts/test-linux.sh` | Run all quality gates in Linux container (clippy, fmt, tests) |
| `cargo build` | Debug build (macOS native) |
| `cargo build --release` | Release build (native) |
| `cargo zigbuild --release --target aarch64-unknown-linux-musl` | Static ARM binary |
| `cargo zigbuild --release --target x86_64-unknown-linux-musl` | Static x86 binary |
| `./scripts/test-libkrun.sh --build-only` | Build musl binary for host arch |
| `cargo test --all-targets` | Run macOS-compatible tests only (pure logic) |
| `cargo clippy --all-targets -- -D warnings` | Lint (zero warnings required) |
| `cargo fmt --check` | Format check |

## Testing

Tests are split into tiers:

| Tier | What | Where it runs |
|------|------|---------------|
| **Tier 1** | Unit tests, pure logic (BPF filters, mock readers) | macOS + Linux |
| **Tier 2** | Fork + seccomp integration tests | Linux only (Colima) |
| **Tier 3** | End-to-end binary tests | Linux only (Colima) |

**`./scripts/test-linux.sh`** is the single source of truth for all quality gates. It:

1. Starts a dedicated Colima VM (`seccomp-sentinel-test` profile)
2. Runs `cargo clippy --all-targets -- -D warnings`
3. Runs `cargo fmt --check`
4. Runs `cargo test --all-targets`
5. Enforces a 10-minute timeout on the test run to prevent hangs

The Colima VM stays running between invocations for fast re-runs. To stop it:

```bash
colima stop --profile seccomp-sentinel-test
```

## Git Hooks

A pre-push hook is installed by `./scripts/setup.sh`. It runs
`./scripts/test-linux.sh` before every push — if any check fails,
the push is blocked.

The hook lives in `.githooks/pre-push` (tracked in the repo). The setup
script points git to it via `git config core.hooksPath .githooks`.

## Local Release Builds

By default, the pre-push hook only runs tests — no release binaries are built.
To also build static musl binaries after tests pass, set `SENTINEL_BUILD_TARGETS`:

```bash
# Build aarch64 musl binary (for krunvm / Apple Silicon VMs)
export SENTINEL_BUILD_TARGETS="aarch64-unknown-linux-musl"

# Build x86_64 musl binary
export SENTINEL_BUILD_TARGETS="x86_64-unknown-linux-musl"

# Build both
export SENTINEL_BUILD_TARGETS="all"

# Disable (default)
unset SENTINEL_BUILD_TARGETS
```

Add the export to your `~/.zshrc` or `~/.bashrc` to persist across sessions.

Binaries are placed in `target/<triple>/release/sentinel`. Requires `cargo-zigbuild` and `zig` (see Prerequisites).

| Target | Use case |
|--------|----------|
| `aarch64-unknown-linux-musl` | Apple Silicon VMs (krunvm/libkrun), ARM servers |
| `x86_64-unknown-linux-musl` | Intel/AMD Linux servers, x86 containers |

## CI

All linting, formatting, and testing happens locally via the pre-push hook.
CI only handles what can't be done locally: cross-compilation builds for
`x86_64` and `aarch64` (15-minute timeout). Static musl binaries for releases
are produced by the release workflow (triggered on `v*` tags).

## Tech Stack

| Field | Value |
|-------|-------|
| Language | Rust (stable channel, no nightly) |
| Build target | Static musl binaries (x86_64 + aarch64) |
| Min kernel | Linux 5.0 (seccomp notify), preferred 5.6+ (pidfd_getfd) |
| License | MIT OR Apache-2.0 |

## Project Structure

```text
src/                          # Production Rust source
tests/harness/                # Fork + seccomp test harness
tests/fixtures/policies/      # YAML policy fixtures
scripts/setup.sh              # Post-clone setup (run once)
scripts/test-linux.sh         # Full quality gates (Linux container)
.githooks/pre-push            # Pre-push hook (blocks push on failure)
.github/workflows/ci.yml      # GitHub Actions CI
```
