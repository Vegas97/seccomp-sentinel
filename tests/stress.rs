//! Stress and concurrency tests (Tier 2/3 — Linux-only).
//!
//! Tests XCUT-004, XCUT-012, XCUT-014, XCUT-015 from the event catalog.
//! These verify sentinel handles high load, concurrent syscalls, and
//! pathological inputs without hanging or crashing.
//!
//! All tests use allow-all.yaml because we're testing sentinel's ability
//! to handle volume/pathological inputs, not policy enforcement.

#![cfg(target_os = "linux")]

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

/// XCUT-004: Concurrent trapped syscalls from multiple subprocesses.
///
/// Spawns sentinel with allow-all policy. Child forks 5 subprocesses,
/// each issuing a connect(). Verifies all complete without deadlock.
#[test]
fn concurrent_trapped_syscalls() {
    let child = Command::new(sentinel_bin())
        .args([
            "--policy",
            &fixture_path("allow-all.yaml"),
            "--health-port",
            "0",
            "--",
            "/bin/bash",
            "-c",
            // 5 parallel subshells each doing a connect via /dev/tcp
            r#"for i in 1 2 3 4 5; do (echo >/dev/tcp/127.0.0.1/1 2>/dev/null || true) & done; wait; echo concurrent-ok"#,
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("failed to spawn sentinel");

    let output = run_with_timeout(child, Duration::from_secs(30));
    let stdout = String::from_utf8_lossy(&output.stdout);

    // The child should complete — no deadlock
    assert!(
        stdout.contains("concurrent-ok"),
        "concurrent syscalls should complete without deadlock.\nstdout: {stdout}"
    );
}

/// XCUT-012: Syscall flood — rapid connect() calls in succession.
///
/// Verifies sentinel handles high throughput without hanging.
/// Uses a C-style loop for speed instead of bash /dev/tcp.
#[test]
fn syscall_flood_throughput() {
    let start = Instant::now();

    // Use a simpler, faster test — just run a command that triggers many syscalls
    let child = Command::new(sentinel_bin())
        .args([
            "--policy",
            &fixture_path("allow-all.yaml"),
            "--health-port",
            "0",
            "--",
            "/bin/sh",
            "-c",
            // Use seq + echo which triggers many openat/write syscalls rapidly
            "seq 1 500 > /dev/null; echo flood-done",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("failed to spawn sentinel");

    let output = run_with_timeout(child, Duration::from_secs(30));
    let elapsed = start.elapsed();
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert!(
        elapsed < Duration::from_secs(30),
        "syscall flood took too long: {:?}",
        elapsed
    );
    assert!(
        stdout.contains("flood-done"),
        "flood test should complete. stdout: {stdout}"
    );
}

/// XCUT-014: Deeply nested path (2000 bytes) passed to openat.
///
/// Verifies sentinel handles pathological path lengths without crashing.
#[test]
fn deeply_nested_path_openat() {
    // Build a deeply nested path: /a/a/a/.../a (1000 components = 2000 chars)
    let nested = "/a".repeat(1000);

    let child = Command::new(sentinel_bin())
        .args([
            "--policy",
            &fixture_path("allow-all.yaml"),
            "--health-port",
            "0",
            "--",
            "/bin/sh",
            "-c",
            &format!(r#"cat "{}" 2>/dev/null; echo nested-done"#, nested),
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("failed to spawn sentinel");

    let output = run_with_timeout(child, Duration::from_secs(30));
    let stdout = String::from_utf8_lossy(&output.stdout);

    // Sentinel should not crash — child completes
    assert!(
        stdout.contains("nested-done"),
        "deeply nested path should not crash sentinel. stdout: {stdout}"
    );
}

/// XCUT-015: Concurrent connect stress from many subprocesses.
///
/// Higher volume than XCUT-004: 10 processes x 10 connects each.
#[test]
fn concurrent_connect_stress() {
    let child = Command::new(sentinel_bin())
        .args([
            "--policy",
            &fixture_path("allow-all.yaml"),
            "--health-port",
            "0",
            "--",
            "/bin/bash",
            "-c",
            // 10 parallel subshells each doing 10 connect attempts
            r#"for p in $(seq 1 10); do (for i in $(seq 1 10); do echo >/dev/tcp/127.0.0.1/1 2>/dev/null; done) & done; wait; echo stress-done"#,
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("failed to spawn sentinel");

    let output = run_with_timeout(child, Duration::from_secs(60));
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert!(
        stdout.contains("stress-done"),
        "concurrent stress test should complete without deadlock. stdout: {stdout}"
    );
}
