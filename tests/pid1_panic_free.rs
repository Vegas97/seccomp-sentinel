//! Tests that PID 1 supervisor paths handle errors gracefully without panicking.
//!
//! Tier 2 (Linux-only): wait_for_child_exit uses waitpid which is Linux-only.

/// Verify that wait_for_child_exit returns a valid exit code for a normal child.
/// This exercises the happy path to confirm the function signature change
/// (panic → error return) doesn't break normal operation.
#[cfg(target_os = "linux")]
#[test]
fn wait_for_child_exit_returns_code_not_panic() {
    use sentinel::supervisor::pid1::{install_signal_handlers, wait_for_child_exit};
    use std::sync::atomic::AtomicI32;
    use std::sync::Arc;

    let child_pid = unsafe { libc::fork() };
    assert!(child_pid >= 0, "fork failed");

    if child_pid == 0 {
        // Child: exit with code 42
        unsafe { libc::_exit(42) };
    }

    let pid = nix::unistd::Pid::from_raw(child_pid);
    let exit_status = Arc::new(AtomicI32::new(-1));
    install_signal_handlers(pid, exit_status.clone());

    let code = wait_for_child_exit(pid, &exit_status);
    assert_eq!(code, 42, "should return child's exit code");
}

/// Verify that wait_for_child_exit handles ECHILD gracefully (child already reaped).
#[cfg(target_os = "linux")]
#[test]
fn wait_for_child_exit_echild_returns_fallback() {
    use sentinel::supervisor::pid1::wait_for_child_exit;
    use std::sync::atomic::AtomicI32;

    // Use a PID that doesn't exist (our own PID won't be a child)
    let bogus_pid = nix::unistd::Pid::from_raw(std::process::id() as i32);
    let exit_status = AtomicI32::new(-1);

    // This should return 1 (ECHILD fallback), not panic
    let code = wait_for_child_exit(bogus_pid, &exit_status);
    assert!(
        code >= 0,
        "should return a non-negative exit code, not panic"
    );
}
