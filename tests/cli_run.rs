//! Tier 3 end-to-end binary tests — Linux-only.
//!
//! Spawns the `sentinel` binary as a subprocess to test the full execution flow.

#![cfg(target_os = "linux")]

use std::process::Command;

fn sentinel_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_sentinel"))
}

#[test]
fn run_echo_with_allow_all_policy() {
    let output = sentinel_bin()
        .args([
            "--policy",
            "tests/fixtures/policies/allow-all.yaml",
            "--",
            "/bin/echo",
            "hello",
        ])
        .output()
        .expect("failed to spawn sentinel");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("hello"),
        "expected 'hello' in stdout, got: {stdout}"
    );
    assert!(
        output.status.success(),
        "expected exit 0, got: {}",
        output.status
    );
}

#[test]
fn invalid_policy_path_exits_1() {
    let output = sentinel_bin()
        .args([
            "--policy",
            "nonexistent-policy.yaml",
            "--",
            "/bin/echo",
            "hello",
        ])
        .output()
        .expect("failed to spawn sentinel");

    assert!(
        !output.status.success(),
        "expected non-zero exit, got: {}",
        output.status
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("No such file") || stderr.contains("not found") || stderr.contains("error"),
        "expected error message in stderr, got: {stderr}"
    );
}
