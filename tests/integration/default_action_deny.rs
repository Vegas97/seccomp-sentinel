//! Tier 3: Verify sentinel works with `default_action: deny` policies.
//!
//! Regression test for the BPF default_action leak bug — previously, the policy's
//! `default_action: deny` was mapped into the BPF filter's default return, causing
//! ALL non-monitored syscalls (read, write, mmap, exit_group, etc.) to be denied
//! at the kernel level. This created an undead child process that could never exit.

use std::process::Command;
use std::time::Duration;

/// Sentinel with `deny-all.yaml` (default_action: deny, rules: []) should let
/// the child run — non-monitored syscalls pass through the BPF filter, and with
/// no rules there are no monitored syscalls, so nothing is intercepted.
#[test]
fn deny_all_policy_child_runs_and_exits() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_sentinel"))
        .args([
            "--policy",
            "tests/fixtures/policies/deny-all.yaml",
            "--health-port",
            "0",
            "--",
            "/bin/sh",
            "-c",
            "echo alive",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("failed to spawn sentinel");

    // Must complete within 5 seconds — the bug causes an infinite hang
    let timeout = Duration::from_secs(5);
    let start = std::time::Instant::now();

    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let output = child.wait_with_output().unwrap();
                let stdout = String::from_utf8_lossy(&output.stdout);
                assert!(
                    stdout.contains("alive"),
                    "child should produce output, got stdout: {stdout}"
                );
                assert!(status.success(), "child should exit 0, got: {status}");
                return;
            }
            Ok(None) => {
                if start.elapsed() > timeout {
                    let _ = child.kill();
                    let _ = child.wait(); // reap zombie
                    panic!(
                        "sentinel hung for >5s with deny-all policy — \
                         BPF default_action leak is still present"
                    );
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => panic!("error waiting for sentinel: {e}"),
        }
    }
}

/// Sentinel with `deny-default-shell.yaml` (default_action: deny, allows /bin/sh)
/// should allow `/bin/sh -c "echo alive"` to run. Non-monitored syscalls pass
/// through the BPF filter, and monitored ones are evaluated by the policy.
#[test]
fn deny_default_shell_policy_child_runs_and_exits() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_sentinel"))
        .args([
            "--policy",
            "tests/fixtures/policies/deny-default-shell.yaml",
            "--health-port",
            "0",
            "--",
            "/bin/sh",
            "-c",
            "echo alive",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("failed to spawn sentinel");

    let timeout = Duration::from_secs(5);
    let start = std::time::Instant::now();

    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let output = child.wait_with_output().unwrap();
                let stdout = String::from_utf8_lossy(&output.stdout);
                assert!(
                    stdout.contains("alive"),
                    "child should produce output with deny-default-shell policy, got stdout: {stdout}"
                );
                assert!(
                    status.success(),
                    "child should exit 0 with deny-default-shell policy, got: {status}"
                );
                return;
            }
            Ok(None) => {
                if start.elapsed() > timeout {
                    let _ = child.kill();
                    let _ = child.wait(); // reap zombie
                    panic!(
                        "sentinel hung for >5s with deny-default-shell policy — \
                         BPF default_action leak is still present"
                    );
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => panic!("error waiting for sentinel: {e}"),
        }
    }
}
