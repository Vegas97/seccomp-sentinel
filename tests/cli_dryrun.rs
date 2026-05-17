//! Tier 3 end-to-end tests for `sentinel dry-run` — Linux-only.
//!
//! Validates that dry-run mode runs the command but downgrades
//! deny/kill actions to log-only.

#![cfg(target_os = "linux")]

use std::process::Command;

fn sentinel_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_sentinel"))
}

#[test]
fn dryrun_allows_command_to_complete() {
    let output = sentinel_bin()
        .args([
            "--policy",
            "tests/fixtures/policies/deny-all.yaml",
            "dry-run",
            "--",
            "/bin/echo",
            "dry-run-test",
        ])
        .output()
        .expect("failed to spawn sentinel");

    assert!(
        output.status.success(),
        "expected exit 0, got: {} stderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("dry-run-test"),
        "expected 'dry-run-test' in stdout, got: {stdout}"
    );
}

#[test]
fn dryrun_logs_contain_mode() {
    let output = sentinel_bin()
        .args([
            "--policy",
            "tests/fixtures/policies/dry-run-monitor.yaml",
            "dry-run",
            "--",
            "/bin/echo",
            "hello",
        ])
        .output()
        .expect("failed to spawn sentinel");

    // Note: don't assert exit success here — the supervisor loop is not yet
    // wired up, so intercepted syscalls return ENOSYS. This test only checks
    // that the mode is correctly logged in stderr.
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("dry-run"),
        "expected 'dry-run' in stderr log output, got: {stderr}"
    );
}

#[test]
fn dryrun_exit_code_matches_child() {
    let output = sentinel_bin()
        .args([
            "--policy",
            "tests/fixtures/policies/allow-all.yaml",
            "dry-run",
            "--",
            "/bin/sh",
            "-c",
            "exit 42",
        ])
        .output()
        .expect("failed to spawn sentinel");

    assert_eq!(
        output.status.code(),
        Some(42),
        "expected exit code 42, got: {:?}",
        output.status.code()
    );
}
