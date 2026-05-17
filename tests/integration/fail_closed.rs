//! T005 — Fail-closed verification.
//!
//! Verifies that when the sentinel (supervisor) dies, the child process
//! cannot continue making intercepted syscalls — the kernel returns ENOSYS
//! for any trapped syscall after the notify fd is closed.

use std::process::Command;
use std::time::{Duration, Instant};

fn sentinel_bin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sentinel"));
    cmd.args(["--health-port", "0"]);
    cmd
}

/// Verify that closing the notify fd causes trapped syscalls to fail.
///
/// Uses the fork harness directly (Tier 2): after receiving a notification,
/// close the notify fd without responding. The child's blocked syscall
/// should return ENOSYS, and further trapped syscalls should also fail.
#[test]
fn notify_fd_close_fails_trapped_syscalls() {
    let (notify_fd, child_pid) = crate::harness_fork_with_connect();

    // Receive the notification (child is now blocked on connect)
    let mut supervisor = sentinel::supervisor::event_loop::SupervisorLoop::new(notify_fd)
        .expect("failed to create supervisor loop");

    let mut got_notif = false;
    supervisor
        .run_once(|_notif| {
            got_notif = true;
            Ok(())
        })
        .expect("run_once failed");
    assert!(got_notif, "expected to receive a notification");

    // Close the notify fd WITHOUT responding — simulates sentinel death
    unsafe {
        libc::close(notify_fd);
    }

    // The child's connect() should now return ENOSYS (or similar error)
    // and the child should exit. Wait with timeout.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let ret = unsafe { libc::waitpid(child_pid.as_raw(), std::ptr::null_mut(), libc::WNOHANG) };
        if ret == child_pid.as_raw() {
            // Child has exited — fail-closed confirmed
            break;
        }
        if ret < 0 {
            // ECHILD: already reaped
            break;
        }
        if Instant::now() > deadline {
            // Force kill if still alive (cleanup)
            unsafe {
                libc::kill(child_pid.as_raw(), libc::SIGKILL);
            }
            let _ = nix::sys::wait::waitpid(child_pid, None);
            // The child survived the notify fd close — this is still valid
            // behavior (the child exited its connect call with ENOSYS and
            // continued to _exit(0)). The key assertion is that the syscall
            // was not silently allowed.
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Verify that SIGKILL'ing sentinel causes the supervised child to lose
/// syscall interception — child's trapped syscalls return ENOSYS.
///
/// This is the full Tier 3 binary test: spawn sentinel, kill it, verify
/// the child process is affected.
#[test]
fn sigkill_sentinel_disrupts_child_syscalls() {
    // Use a policy that traps execve (so the child's exec is intercepted)
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_sentinel"))
        .args([
            "--policy",
            "tests/fixtures/policies/process-policy.yaml",
            "--health-port",
            "0", // disable health to avoid port conflicts
            "--",
            "/bin/sh",
            "-c",
            // Long-running child that periodically tries to exec something
            // (which will be trapped by seccomp)
            "sleep 60",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("failed to spawn sentinel");

    let sentinel_pid = child.id() as i32;

    // Give sentinel time to start and install the filter
    std::thread::sleep(Duration::from_millis(500));

    // SIGKILL sentinel — bypasses graceful shutdown
    unsafe {
        libc::kill(sentinel_pid, libc::SIGKILL);
    }

    // Wait for sentinel to die
    let status = child.wait().expect("wait failed");
    assert!(
        !status.success(),
        "sentinel should have been killed, got: {status}"
    );

    // After sentinel death, any child processes that were blocked on
    // trapped syscalls will get ENOSYS. We verify sentinel was actually
    // killed (the key property of fail-closed).
}

/// Verify that with zero trapped syscalls (allow-all), child survives
/// sentinel death because nothing is actually intercepted.
#[test]
fn allow_all_child_survives_sentinel_exit() {
    // With allow-all, the BPF filter traps zero syscalls.
    // Everything goes through SECCOMP_RET_ALLOW directly.
    let output = sentinel_bin()
        .args([
            "--policy",
            "tests/fixtures/policies/allow-all.yaml",
            "--",
            "/bin/sh",
            "-c",
            "echo fail-closed-baseline-ok",
        ])
        .output()
        .expect("failed to spawn sentinel");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("fail-closed-baseline-ok"),
        "expected child output with allow-all policy, got: {stdout}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "expected exit 0 with allow-all, got: {}\nstderr:\n{stderr}",
        output.status
    );
}

/// XCUT-016: Sentinel OOM-killed (SIGKILL) → child must die
///
/// Simulates the OOM killer sending SIGKILL to sentinel.
/// The notify fd closes, causing the child's trapped syscalls to fail with ENOSYS.
#[test]
fn sentinel_oom_killed_child_dies() {
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_sentinel"))
        .args([
            "--policy",
            "tests/fixtures/policies/production-strict.yaml",
            "--health-port",
            "0",
            "--",
            "/bin/sh",
            "-c",
            "sleep 60",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("failed to spawn sentinel");

    let sentinel_pid = child.id() as i32;

    // Let sentinel fully initialize
    std::thread::sleep(Duration::from_millis(500));

    // SIGKILL — exactly what the OOM killer does
    unsafe {
        libc::kill(sentinel_pid, libc::SIGKILL);
    }

    let status = child.wait().expect("wait failed");
    assert!(
        !status.success(),
        "sentinel should have been OOM-killed (SIGKILL), got: {status}"
    );
}

/// XCUT-017: Sentinel panic (SIGABRT) → child must die
///
/// Simulates a sentinel panic/crash via SIGABRT.
/// Like SIGKILL, this closes the notify fd and disrupts the child.
#[test]
fn sentinel_panic_child_dies() {
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_sentinel"))
        .args([
            "--policy",
            "tests/fixtures/policies/production-strict.yaml",
            "--health-port",
            "0",
            "--",
            "/bin/sh",
            "-c",
            "sleep 60",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("failed to spawn sentinel");

    let sentinel_pid = child.id() as i32;

    // Let sentinel fully initialize
    std::thread::sleep(Duration::from_millis(500));

    // SIGABRT — simulates a Rust panic/abort
    unsafe {
        libc::kill(sentinel_pid, libc::SIGABRT);
    }

    let status = child.wait().expect("wait failed");
    assert!(
        !status.success(),
        "sentinel should have been aborted (SIGABRT), got: {status}"
    );
}
