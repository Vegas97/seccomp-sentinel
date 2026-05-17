//! T001 — Integration: real seccomp interception with mixed policy.
//!
//! Spawns sentinel with a policy that allows openat /tmp/*, allows execve
//! /bin/sh and /bin/cat, denies other execve, and denies all connect.
//! Verifies policy decisions via JSON log parsing on stderr.

use std::process::Command;

fn sentinel_bin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sentinel"));
    cmd.args(["--health-port", "0"]);
    cmd
}

#[test]
fn mixed_policy_logs_startup_and_shutdown() {
    let output = sentinel_bin()
        .args([
            "--policy",
            "tests/fixtures/policies/test-policy-mixed.yaml",
            "--",
            "/bin/sh",
            "-c",
            "cat /dev/null; exit 0",
        ])
        .output()
        .expect("failed to spawn sentinel");

    let stderr = String::from_utf8_lossy(&output.stderr);

    // Parse JSON log lines from stderr
    let logs: Vec<serde_json::Value> = stderr
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect();

    // Must have a startup event
    assert!(
        logs.iter().any(|e| e["event"] == "startup"),
        "expected startup event in logs, got: {stderr}"
    );

    // Must have a shutdown event
    assert!(
        logs.iter().any(|e| e["event"] == "shutdown"),
        "expected shutdown event in logs, got: {stderr}"
    );
}

#[test]
fn mixed_policy_allows_execve_for_shell() {
    let output = sentinel_bin()
        .args([
            "--policy",
            "tests/fixtures/policies/test-policy-mixed.yaml",
            "--",
            "/bin/sh",
            "-c",
            "echo sentinel-test-ok",
        ])
        .output()
        .expect("failed to spawn sentinel");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("sentinel-test-ok"),
        "expected child output, got stdout: {stdout}"
    );

    // Child should exit successfully (shell was allowed)
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "expected exit 0, got: {}\nstderr:\n{stderr}",
        output.status
    );
}

#[test]
fn mixed_policy_logs_policy_decisions() {
    let output = sentinel_bin()
        .args([
            "--policy",
            "tests/fixtures/policies/test-policy-mixed.yaml",
            "--",
            "/bin/sh",
            "-c",
            "cat /dev/null; exit 0",
        ])
        .output()
        .expect("failed to spawn sentinel");

    let stderr = String::from_utf8_lossy(&output.stderr);

    // Parse JSON log lines
    let logs: Vec<serde_json::Value> = stderr
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect();

    // Should have at least one policy_decision event
    let decisions: Vec<&serde_json::Value> = logs
        .iter()
        .filter(|e| e["event"] == "policy_decision")
        .collect();

    assert!(
        !decisions.is_empty(),
        "expected policy_decision events in logs, got: {stderr}"
    );

    // Every policy_decision should have an action field
    for decision in &decisions {
        assert!(
            decision["action"].is_string(),
            "policy_decision missing action: {decision}"
        );
    }
}

#[test]
fn mixed_policy_denies_blocked_execve() {
    // Run a shell that tries to exec a denied binary
    let output = sentinel_bin()
        .args([
            "--policy",
            "tests/fixtures/policies/test-policy-mixed.yaml",
            "--",
            "/bin/sh",
            "-c",
            // /usr/bin/id is not in the allow list — should be denied
            "/usr/bin/id 2>/dev/null; echo exit=$?",
        ])
        .output()
        .expect("failed to spawn sentinel");

    let stderr = String::from_utf8_lossy(&output.stderr);

    // Parse JSON log lines
    let logs: Vec<serde_json::Value> = stderr
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect();

    // Should have a deny decision for execve
    let deny_decisions: Vec<&serde_json::Value> = logs
        .iter()
        .filter(|e| e["event"] == "policy_decision" && e["action"] == "deny")
        .collect();

    assert!(
        !deny_decisions.is_empty(),
        "expected deny policy_decision for blocked execve, got: {stderr}"
    );
}
