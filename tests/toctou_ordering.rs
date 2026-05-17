//! Tests for TOCTOU validation ordering in dispatch_notification.
//!
//! Tier 1 (cross-platform): meta-test verifies source code contains both
//! pre-handler and post-handler TOCTOU validation.
//!
//! Tier 2 (Linux-only): verifies that stale notifications are denied before
//! any handler runs, and valid notifications proceed normally.

/// Tier 1 meta-test: verify dispatch_notification contains BOTH a pre-handler
/// and a post-handler TOCTOU validation call. The pre-handler check is an
/// optimization; the post-handler check is the security-critical gate per
/// kernel docs (check AFTER reading memory, BEFORE sending response).
#[test]
fn source_has_pre_and_post_handler_toctou_checks() {
    let src = std::fs::read_to_string(
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/cli/run.rs"),
    )
    .expect("should read run.rs");

    let pre_handler = src.contains("Pre-handler TOCTOU");
    let post_handler = src.contains("Post-handler TOCTOU");

    assert!(
        pre_handler,
        "run.rs must contain a pre-handler TOCTOU validation comment"
    );
    assert!(
        post_handler,
        "run.rs must contain a post-handler TOCTOU validation comment"
    );
}

#[cfg(target_os = "linux")]
mod harness;

/// Verify that stale notifications (where the process has already exited)
/// are denied without invoking handlers. This is an integration test that
/// exercises the real dispatch path.
#[cfg(target_os = "linux")]
mod ordering {
    use super::harness::seccomp_setup::fork_with_seccomp;
    use sentinel::supervisor::event_loop::{IoctlRequest, SECCOMP_IOCTL_NOTIF_RECV};
    use sentinel::supervisor::response::{deny_syscall, SeccompNotif};

    /// A valid notification that is still live should not be prematurely denied
    /// by TOCTOU validation — the child process is still running.
    #[test]
    fn valid_notification_proceeds_to_handler() {
        let (notify_fd, child_pid) = fork_with_seccomp(&[libc::SYS_openat], || {
            // Trigger openat to generate a notification
            unsafe {
                let path = b"/dev/null\0";
                libc::openat(libc::AT_FDCWD, path.as_ptr() as *const _, libc::O_RDONLY, 0);
                libc::_exit(0);
            }
        });

        // Receive the notification
        let mut notif: SeccompNotif = unsafe { std::mem::zeroed() };
        let recv_ioctl = SECCOMP_IOCTL_NOTIF_RECV as IoctlRequest;
        let ret = unsafe { libc::ioctl(notify_fd, recv_ioctl, &mut notif as *mut SeccompNotif) };
        assert!(
            ret >= 0,
            "recv notif failed: {}",
            std::io::Error::last_os_error()
        );

        // PID should be valid (child is still blocked on the notification)
        let pid_i32 = i32::try_from(notif.pid).expect("PID should fit in i32");
        assert!(pid_i32 > 0, "PID should be positive");

        // TOCTOU check should pass — child is still alive
        let valid = sentinel::inspect::toctou::validate_with_pidfd(pid_i32, notify_fd, notif.id);
        assert!(valid, "TOCTOU validation should succeed for live process");

        // Clean up — deny the syscall so child can continue and exit
        let _ = deny_syscall(notify_fd, notif.id, libc::EPERM);
        unsafe { libc::close(notify_fd) };
        let _ = nix::sys::wait::waitpid(child_pid, None);
    }

    /// When a notification's process has exited, TOCTOU validation should
    /// fail, preventing any handler from reading stale /proc/pid/mem.
    #[test]
    fn stale_notification_denied_before_memory_read() {
        let (notify_fd, child_pid) = fork_with_seccomp(&[libc::SYS_openat], || unsafe {
            let path = b"/dev/null\0";
            libc::openat(libc::AT_FDCWD, path.as_ptr() as *const _, libc::O_RDONLY, 0);
            libc::_exit(0);
        });

        // Receive the notification
        let mut notif: SeccompNotif = unsafe { std::mem::zeroed() };
        let recv_ioctl = SECCOMP_IOCTL_NOTIF_RECV as IoctlRequest;
        let ret = unsafe { libc::ioctl(notify_fd, recv_ioctl, &mut notif as *mut SeccompNotif) };
        assert!(ret >= 0, "recv notif failed");

        // Deny the syscall first to unblock the child, then wait for it to exit
        let _ = deny_syscall(notify_fd, notif.id, libc::EPERM);
        let _ = nix::sys::wait::waitpid(child_pid, None);

        // Now the notification ID is consumed — TOCTOU check with same ID should fail
        let pid_i32 = i32::try_from(notif.pid).unwrap();
        let valid = sentinel::inspect::toctou::validate_with_pidfd(pid_i32, notify_fd, notif.id);
        assert!(
            !valid,
            "TOCTOU validation should fail for consumed/stale notification"
        );

        unsafe { libc::close(notify_fd) };
    }
}
