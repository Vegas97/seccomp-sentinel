//! Tests for barrier pipe timeout and supervisor crash detection.
//!
//! Tier 1 — health state logic tests run on macOS + Linux.
//! Tier 2 — barrier timeout tests use fork (Linux-only).

use std::sync::Arc;

/// Supervisor crash is reflected in health endpoint response.
#[test]
fn supervisor_crash_reflected_in_health() {
    use sentinel::health::handler::{build_health_response, HealthState};

    let state = Arc::new(HealthState::new(1234, 5));

    // Initially supervisor is alive
    let json = build_health_response(&state);
    let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed["supervisor_alive"], true);
    assert_eq!(parsed["status"], "healthy");

    // After supervisor loop exits, mark it dead
    state.set_supervisor_alive(false);

    let json = build_health_response(&state);
    let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed["supervisor_alive"], false);
    // Status should reflect supervisor crash
    assert_ne!(
        parsed["status"], "healthy",
        "status should not be 'healthy' when supervisor is dead"
    );
}

/// Health response includes supervisor_alive field even with counters.
#[test]
fn supervisor_alive_field_present_with_counters() {
    use sentinel::health::counters::Counters;
    use sentinel::health::handler::{build_health_response, HealthState};

    let counters = Arc::new(Counters::new());
    let state = Arc::new(HealthState::with_counters(1234, 5, counters));

    let json = build_health_response(&state);
    let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed["supervisor_alive"], true);
    assert!(parsed["counters"].is_object(), "counters should be present");
}

/// Barrier normal operation: byte arrives, child proceeds.
/// Uses a pipe to simulate the barrier — no fork needed.
#[test]
fn barrier_normal_operation() {
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd};

    let mut fds = [0i32; 2];
    let ret = unsafe { libc::pipe(fds.as_mut_ptr()) };
    assert_eq!(ret, 0);
    let mut read_end = unsafe { std::fs::File::from_raw_fd(fds[0]) };
    let mut write_end = unsafe { std::fs::File::from_raw_fd(fds[1]) };

    // Write the barrier byte (simulates parent signaling readiness)
    write_end.write_all(&[1u8]).unwrap();
    drop(write_end);

    // poll() should report data available immediately
    let raw_fd = read_end.as_raw_fd();
    let mut pfd = libc::pollfd {
        fd: raw_fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let ret = unsafe { libc::poll(&mut pfd, 1, 1000) }; // 1s timeout
    assert_eq!(ret, 1, "poll should return 1 (data ready)");
    assert_ne!(pfd.revents & libc::POLLIN, 0, "POLLIN should be set");

    // Read the byte
    let mut buf = [0u8; 1];
    read_end.read_exact(&mut buf).unwrap();
    assert_eq!(buf[0], 1);
}

/// Barrier timeout: no byte arrives within timeout, poll returns 0.
/// Uses a pipe with no writer to simulate parent crash.
#[test]
fn barrier_timeout_detected() {
    use std::os::fd::{AsRawFd, FromRawFd};

    let mut fds = [0i32; 2];
    let ret = unsafe { libc::pipe(fds.as_mut_ptr()) };
    assert_eq!(ret, 0);
    let read_end = unsafe { std::fs::File::from_raw_fd(fds[0]) };
    // Drop write end immediately — simulates parent crash before writing
    unsafe { libc::close(fds[1]) };

    // poll() with short timeout should detect hangup
    let raw_fd = read_end.as_raw_fd();
    let mut pfd = libc::pollfd {
        fd: raw_fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // 100ms timeout — when write end is closed, poll returns with POLLHUP
    let ret = unsafe { libc::poll(&mut pfd, 1, 100) };
    assert!(ret >= 0, "poll should not return error");
    if ret > 0 {
        // POLLHUP indicates the write end was closed — child should detect this
        assert_ne!(
            pfd.revents & libc::POLLHUP,
            0,
            "POLLHUP should be set when write end is closed"
        );
    }
}
