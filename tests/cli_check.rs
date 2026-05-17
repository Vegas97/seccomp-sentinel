//! Tier 3 end-to-end tests for `sentinel check` — Linux-only.

#![cfg(target_os = "linux")]

use std::process::Command;

fn sentinel_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_sentinel"))
}

#[test]
fn check_valid_policy_exits_0() {
    let output = sentinel_bin()
        .args([
            "--policy",
            "tests/fixtures/policies/allow-local-only.yaml",
            "check",
        ])
        .output()
        .expect("failed to spawn sentinel");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "expected exit 0, got: {} stderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        stdout.contains("Policy valid"),
        "expected 'Policy valid' in stdout, got: {stdout}"
    );
    // allow-local-only.yaml has 11 rules
    assert!(
        stdout.contains("11 rules"),
        "expected '11 rules' in stdout, got: {stdout}"
    );
}

#[test]
fn check_invalid_policy_exits_1() {
    let output = sentinel_bin()
        .args([
            "--policy",
            "tests/fixtures/policies/invalid-bad-cidr.yaml",
            "check",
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
        stderr.contains("error"),
        "expected error in stderr, got: {stderr}"
    );
}

#[test]
fn check_nonexistent_policy_exits_1() {
    let output = sentinel_bin()
        .args(["--policy", "nonexistent.yaml", "check"])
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
        "expected file-not-found error in stderr, got: {stderr}"
    );
}
