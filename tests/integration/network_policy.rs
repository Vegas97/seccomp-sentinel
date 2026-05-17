//! T002 — Integration: connect blocking with network policy.
//!
//! Policy allows connect to 127.0.0.0/8, denies connect to all other IPs.
//! Unix socket connect has no IP address, so it falls to default_action: allow.

use std::process::Command;

fn sentinel_bin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sentinel"));
    cmd.args(["--health-port", "0"]);
    cmd
}

#[test]
fn network_policy_allows_localhost_connect() {
    // The shell itself makes connects (e.g., DNS) but we focus on logs
    let output = sentinel_bin()
        .args([
            "--policy",
            "tests/fixtures/policies/network-policy.yaml",
            "--",
            "bash",
            "-c",
            // /dev/tcp is a bash built-in that triggers connect()
            "echo test > /dev/tcp/127.0.0.1/1 2>/dev/null; exit 0",
        ])
        .output()
        .expect("failed to spawn sentinel");

    let stderr = String::from_utf8_lossy(&output.stderr);

    let logs: Vec<serde_json::Value> = stderr
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect();

    // Check for connect policy decisions
    let connect_decisions: Vec<&serde_json::Value> = logs
        .iter()
        .filter(|e| e["event"] == "policy_decision" && e["syscall"] == "connect")
        .collect();

    // Localhost connects should be allowed
    let localhost_allows: Vec<&serde_json::Value> = connect_decisions
        .iter()
        .filter(|e| e["action"] == "allow")
        .copied()
        .collect();

    assert!(
        !localhost_allows.is_empty(),
        "expected allow decision for localhost connect, got: {stderr}"
    );

    // We expect at least startup and shutdown
    assert!(
        logs.iter().any(|e| e["event"] == "startup"),
        "expected startup event, got: {stderr}"
    );
}

#[test]
fn network_policy_denies_external_connect() {
    let output = sentinel_bin()
        .args([
            "--policy",
            "tests/fixtures/policies/network-policy.yaml",
            "--",
            "bash",
            "-c",
            // /dev/tcp is a bash built-in that triggers connect() — should be denied
            "echo test > /dev/tcp/8.8.8.8/53 2>/dev/null; exit 0",
        ])
        .output()
        .expect("failed to spawn sentinel");

    let stderr = String::from_utf8_lossy(&output.stderr);

    let logs: Vec<serde_json::Value> = stderr
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect();

    // Look for deny decisions on connect
    let deny_decisions: Vec<&serde_json::Value> = logs
        .iter()
        .filter(|e| {
            e["event"] == "policy_decision" && e["syscall"] == "connect" && e["action"] == "deny"
        })
        .collect();

    assert!(
        !deny_decisions.is_empty(),
        "expected deny decision for external connect, got: {stderr}"
    );
}

#[test]
fn network_policy_child_completes() {
    // Even with denied connects, child should still exit normally
    // (denied connect returns EPERM, shell handles it)
    let output = sentinel_bin()
        .args([
            "--policy",
            "tests/fixtures/policies/network-policy.yaml",
            "--",
            "/bin/sh",
            "-c",
            "echo network-test-ok",
        ])
        .output()
        .expect("failed to spawn sentinel");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("network-test-ok"),
        "expected child output, got: {stdout}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "expected exit 0, got: {}\nstderr:\n{stderr}",
        output.status
    );
}
