//! T003 — Integration: execve blocking with process policy.
//!
//! Policy allows execve /bin/sh, denies all other execve.
//! Verifies that allowed binaries run and denied binaries are blocked.

use std::process::Command;

fn sentinel_bin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sentinel"));
    cmd.args(["--health-port", "0"]);
    cmd
}

#[test]
fn process_policy_allows_shell() {
    let output = sentinel_bin()
        .args([
            "--policy",
            "tests/fixtures/policies/process-policy.yaml",
            "--",
            "/bin/sh",
            "-c",
            "echo process-test-ok",
        ])
        .output()
        .expect("failed to spawn sentinel");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("process-test-ok"),
        "expected child output, got: {stdout}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "expected exit 0, got: {}\nstderr:\n{stderr}",
        output.status
    );
}

#[test]
fn process_policy_denies_unauthorized_binary() {
    let output = sentinel_bin()
        .args([
            "--policy",
            "tests/fixtures/policies/process-policy.yaml",
            "--",
            "/bin/sh",
            "-c",
            // /usr/bin/id is not /bin/sh, so execve should be denied
            "/usr/bin/id 2>/dev/null; echo exit=$?",
        ])
        .output()
        .expect("failed to spawn sentinel");

    let stderr = String::from_utf8_lossy(&output.stderr);

    let logs: Vec<serde_json::Value> = stderr
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect();

    // Should have a deny decision for execve of the unauthorized binary
    let deny_execve: Vec<&serde_json::Value> = logs
        .iter()
        .filter(|e| {
            e["event"] == "policy_decision" && e["syscall"] == "execve" && e["action"] == "deny"
        })
        .collect();

    assert!(
        !deny_execve.is_empty(),
        "expected deny decision for unauthorized execve, got: {stderr}"
    );
}

#[test]
fn process_policy_logs_allow_for_shell() {
    let output = sentinel_bin()
        .args([
            "--policy",
            "tests/fixtures/policies/process-policy.yaml",
            "--",
            "/bin/sh",
            "-c",
            "exit 0",
        ])
        .output()
        .expect("failed to spawn sentinel");

    let stderr = String::from_utf8_lossy(&output.stderr);

    let logs: Vec<serde_json::Value> = stderr
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect();

    // Should have an allow decision for execve of /bin/sh
    let allow_execve: Vec<&serde_json::Value> = logs
        .iter()
        .filter(|e| {
            e["event"] == "policy_decision" && e["syscall"] == "execve" && e["action"] == "allow"
        })
        .collect();

    assert!(
        !allow_execve.is_empty(),
        "expected allow decision for /bin/sh execve, got: {stderr}"
    );
}
