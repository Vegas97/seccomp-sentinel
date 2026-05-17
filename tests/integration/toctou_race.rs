//! T004 — TOCTOU hardening verification.
//!
//! Uses the fork+seccomp harness to verify that stale notifications are
//! correctly detected and that no false allows occur from expired cookies.

/// Verify that validate_notification returns false for a stale cookie
/// after the child process has exited.
///
/// This test:
/// 1. Forks a child with seccomp trapping connect()
/// 2. Child triggers connect() (blocks on notification)
/// 3. Parent receives notification and gets the ID
/// 4. Parent kills the child
/// 5. Parent validates notification — should return false (stale)
#[test]
fn stale_notification_detected_after_child_exit() {
    use sentinel::inspect::toctou::validate_notification;
    use sentinel::supervisor::event_loop::SupervisorLoop;
    use std::sync::atomic::{AtomicBool, AtomicU64};
    use std::sync::Arc;

    // Use the harness to fork a child with connect() trapped
    let (notify_fd, child_pid) = crate::harness_fork_with_connect();

    // Receive the notification
    let mut supervisor = SupervisorLoop::new(notify_fd).expect("failed to create supervisor loop");
    let notif_id = Arc::new(AtomicU64::new(0));
    let notif_id_clone = notif_id.clone();

    let _shutdown = Arc::new(AtomicBool::new(false));
    supervisor
        .run_once(|notif| {
            notif_id_clone.store(notif.id, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        })
        .expect("run_once failed");

    let id = notif_id.load(std::sync::atomic::Ordering::SeqCst);
    assert!(id != 0, "expected a valid notification ID");

    // Kill the child
    unsafe {
        libc::kill(child_pid.as_raw(), libc::SIGKILL);
    }
    // Reap the child
    let _ = nix::sys::wait::waitpid(child_pid, None);

    // Validate notification — child is dead, so it should be stale
    let valid = validate_notification(notify_fd, id);
    assert!(
        !valid,
        "expected stale notification after child exit, got valid=true"
    );

    // Clean up
    unsafe {
        libc::close(notify_fd);
    }
}

/// Verify that validate_notification returns true for an active notification
/// while the child is still alive and blocked.
#[test]
fn active_notification_validates_as_true() {
    use sentinel::inspect::toctou::validate_notification;
    use sentinel::supervisor::event_loop::SupervisorLoop;
    use sentinel::supervisor::response::deny_syscall;
    use std::sync::atomic::AtomicU64;
    use std::sync::Arc;

    let (notify_fd, child_pid) = crate::harness_fork_with_connect();

    let mut supervisor = SupervisorLoop::new(notify_fd).expect("failed to create supervisor loop");
    let notif_id = Arc::new(AtomicU64::new(0));
    let notif_id_clone = notif_id.clone();

    supervisor
        .run_once(|notif| {
            notif_id_clone.store(notif.id, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        })
        .expect("run_once failed");

    let id = notif_id.load(std::sync::atomic::Ordering::SeqCst);

    // Child is still alive and blocked — notification should be valid
    let valid = validate_notification(notify_fd, id);
    assert!(
        valid,
        "expected active notification while child is blocked, got valid=false"
    );

    // Clean up: deny the syscall so child unblocks, then reap
    let _ = deny_syscall(notify_fd, id, libc::EPERM);
    unsafe {
        libc::kill(child_pid.as_raw(), libc::SIGKILL);
    }
    let _ = nix::sys::wait::waitpid(child_pid, None);
    unsafe {
        libc::close(notify_fd);
    }
}

/// Verify that validate_with_pidfd also detects stale notifications.
#[test]
fn pidfd_validation_detects_stale() {
    use sentinel::inspect::toctou::validate_with_pidfd;
    use sentinel::supervisor::event_loop::SupervisorLoop;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;

    let (notify_fd, child_pid) = crate::harness_fork_with_connect();

    let mut supervisor = SupervisorLoop::new(notify_fd).expect("failed to create supervisor loop");
    let notif_id = Arc::new(AtomicU64::new(0));
    let notif_id_clone = notif_id.clone();

    supervisor
        .run_once(|notif| {
            notif_id_clone.store(notif.id, Ordering::SeqCst);
            Ok(())
        })
        .expect("run_once failed");

    let id = notif_id.load(Ordering::SeqCst);
    let pid = child_pid.as_raw();

    // Kill child
    unsafe {
        libc::kill(pid, libc::SIGKILL);
    }
    let _ = nix::sys::wait::waitpid(child_pid, None);

    // validate_with_pidfd should detect dead process
    let valid = validate_with_pidfd(pid, notify_fd, id);
    assert!(
        !valid,
        "expected pidfd validation to detect stale notification"
    );

    unsafe {
        libc::close(notify_fd);
    }
}
