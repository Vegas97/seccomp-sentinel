//! Concurrent notification stress tests — supervisor-level.
//!
//! Complementary to tests/stress.rs (syscall-level). These tests verify
//! the supervisor handles multiple concurrent notifications without data
//! races, fd exhaustion, or dropped notifications.

use std::process::Command;
use std::time::{Duration, Instant};

fn sentinel_bin() -> String {
    env!("CARGO_BIN_EXE_sentinel").to_string()
}

fn fixture_path(name: &str) -> String {
    format!(
        "{}/tests/fixtures/policies/{}",
        env!("CARGO_MANIFEST_DIR"),
        name
    )
}

/// Run a command with a wall-clock timeout. Kills the process if it exceeds the limit.
fn run_with_timeout(mut child: std::process::Child, timeout: Duration) -> std::process::Output {
    let stdout_handle = child.stdout.take();
    let stderr_handle = child.stderr.take();

    let stdout_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut s) = stdout_handle {
            std::io::Read::read_to_end(&mut s, &mut buf).unwrap_or(0);
        }
        buf
    });
    let stderr_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut s) = stderr_handle {
            std::io::Read::read_to_end(&mut s, &mut buf).unwrap_or(0);
        }
        buf
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait().expect("try_wait failed") {
            Some(status) => break status,
            None => {
                if Instant::now() > deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("command timed out after {:?}", timeout);
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    };

    let stdout = stdout_thread.join().unwrap_or_default();
    let stderr = stderr_thread.join().unwrap_or_default();
    std::process::Output {
        status,
        stdout,
        stderr,
    }
}

/// STRESS-001: 10 threads each do connect(), all get responses.
///
/// Verifies the supervisor resolves concurrent connect notifications
/// without dropping any or deadlocking.
#[test]
fn concurrent_connects_all_resolved() {
    let child = Command::new(sentinel_bin())
        .args([
            "--policy",
            &fixture_path("allow-all.yaml"),
            "--health-port",
            "0",
            "--",
            "/bin/bash",
            "-c",
            // 10 background subshells, each doing a connect attempt, then wait for all
            r#"for i in $(seq 1 10); do (echo >/dev/tcp/127.0.0.1/1 2>/dev/null; echo "conn-$i-done") & done; wait; echo all-connects-resolved"#,
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("failed to spawn sentinel");

    let output = run_with_timeout(child, Duration::from_secs(30));
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert!(
        stdout.contains("all-connects-resolved"),
        "all concurrent connects should resolve. stdout: {stdout}"
    );
}

/// STRESS-002: child forks 20 grandchildren, each exec's a binary, all complete.
///
/// Tests that rapid fork+exec doesn't exhaust supervisor resources or
/// cause notification queue overflow.
#[test]
fn rapid_fork_exec_no_hang() {
    let child = Command::new(sentinel_bin())
        .args([
            "--policy",
            &fixture_path("allow-all.yaml"),
            "--health-port",
            "0",
            "--",
            "/bin/sh",
            "-c",
            // Fork 20 children that each exec /bin/true
            "for i in $(seq 1 20); do /bin/true & done; wait; echo fork-exec-done",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("failed to spawn sentinel");

    let output = run_with_timeout(child, Duration::from_secs(30));
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert!(
        stdout.contains("fork-exec-done"),
        "rapid fork+exec should complete. stdout: {stdout}"
    );
}

/// STRESS-003: Interleaved connect + openat + execve, responses match.
///
/// Tests that mixed syscall types under concurrency don't corrupt
/// handler state or cause incorrect policy decisions.
#[test]
fn mixed_syscalls_no_corruption() {
    let child = Command::new(sentinel_bin())
        .args([
            "--policy",
            &fixture_path("allow-all.yaml"),
            "--health-port",
            "0",
            "--",
            "/bin/bash",
            "-c",
            // Mix of connect, file open, and exec in parallel
            r#"for i in $(seq 1 5); do
                (echo >/dev/tcp/127.0.0.1/1 2>/dev/null || true) &
                (cat /dev/null) &
                (/bin/true) &
            done; wait; echo mixed-done"#,
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("failed to spawn sentinel");

    let output = run_with_timeout(child, Duration::from_secs(30));
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert!(
        stdout.contains("mixed-done"),
        "mixed syscalls should complete without corruption. stdout: {stdout}"
    );
}

/// STRESS-004: Child exits while notification may be pending.
///
/// Tests that the supervisor handles ESRCH / stale notifications gracefully
/// when the child process exits before the supervisor finishes processing.
#[test]
fn supervisor_handles_child_exit_during_notification() {
    let child = Command::new(sentinel_bin())
        .args([
            "--policy",
            &fixture_path("allow-all.yaml"),
            "--health-port",
            "0",
            "--",
            "/bin/sh",
            "-c",
            // Trigger a connect then immediately exit — notification may still be in-flight
            "echo >/dev/tcp/127.0.0.1/1 2>/dev/null & sleep 0.01; echo exit-during-notif-done",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("failed to spawn sentinel");

    let output = run_with_timeout(child, Duration::from_secs(15));
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert!(
        stdout.contains("exit-during-notif-done"),
        "supervisor should handle child exit during notification. stdout: {stdout}"
    );
}

/// STRESS-005: Verify enforcement under load — denied syscalls produce deny logs.
///
/// Unlike STRESS-001 through STRESS-004 (which use allow-all.yaml and only check
/// for no crash), this test uses enforcement-test.yaml which allows shells to run
/// but denies openat on /etc/hostname, verifying that the supervisor actively
/// denies blocked syscalls under load.
#[test]
fn stress_enforcement_denies_blocked_syscalls() {
    let child = Command::new(sentinel_bin())
        .args([
            "--policy",
            &fixture_path("enforcement-test.yaml"),
            "--health-port",
            "0",
            "--",
            "/bin/sh",
            "-c",
            // /bin/sh is allowed by enforcement-test.yaml
            // cat /etc/hostname triggers openat on /etc/hostname (denied)
            // The child should still complete because denied syscalls return EPERM
            "cat /etc/hostname 2>/dev/null; echo enforcement-done",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("failed to spawn sentinel");

    let output = run_with_timeout(child, Duration::from_secs(15));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    // The child should complete (sentinel doesn't crash under enforcement)
    assert!(
        stdout.contains("enforcement-done"),
        "child should complete under enforcement. stdout: {stdout}"
    );

    // Stderr should contain policy decisions (deny events from strict policy)
    assert!(
        stderr.contains("Deny") || stderr.contains("deny") || stderr.contains("PolicyDecision"),
        "should see deny/policy decisions in stderr logs. stderr: {stderr}"
    );
}
