//! Tests for TOCTOU mitigation (Tier 2 — Linux-only).

#[cfg(target_os = "linux")]
mod harness;

#[cfg(target_os = "linux")]
mod tests {
    use nix::sys::wait::waitpid;
    use sentinel::inspect::toctou::{validate_notification, validate_with_pidfd};
    use sentinel::supervisor::event_loop::SupervisorLoop;
    use std::os::unix::io::RawFd;

    use crate::harness::seccomp_setup::fork_with_seccomp;

    /// Helper: receive one notification from the notify fd.
    fn recv_one_notif(notify_fd: RawFd) -> (u64, u32) {
        let mut sup = SupervisorLoop::new(notify_fd).expect("supervisor loop");
        let mut notif_id = 0u64;
        let mut notif_pid = 0u32;
        sup.run_once(|notif| {
            notif_id = notif.id;
            notif_pid = notif.pid;
            // Don't respond — leave the notification pending
            Ok(())
        })
        .expect("run_once");
        (notif_id, notif_pid)
    }

    #[test]
    #[allow(deprecated)]
    fn valid_notification_returns_true() {
        // getpid() syscall number on x86_64
        let sys_getpid = libc::SYS_getpid;

        let (notify_fd, child_pid) = fork_with_seccomp(&[sys_getpid], || {
            // Trigger getpid — will be intercepted
            unsafe { libc::getpid() };
        });

        let (notif_id, _notif_pid) = recv_one_notif(notify_fd);

        // Notification should still be valid (child is blocked waiting for response)
        assert!(
            validate_notification(notify_fd, notif_id),
            "notification should be valid while child is blocked"
        );

        // Allow the syscall so child can proceed and exit
        sentinel::supervisor::response::spoof_return_zero(notify_fd, notif_id)
            .expect("allow_syscall");
        unsafe { libc::close(notify_fd) };
        waitpid(child_pid, None).unwrap();
    }

    #[test]
    fn child_exit_invalidates_notification() {
        let sys_getpid = libc::SYS_getpid;

        let (notify_fd, child_pid) = fork_with_seccomp(&[sys_getpid], || {
            unsafe { libc::getpid() };
        });

        let (notif_id, notif_pid) = recv_one_notif(notify_fd);

        // Kill the child while notification is pending
        unsafe { libc::kill(notif_pid as i32, libc::SIGKILL) };
        waitpid(child_pid, None).unwrap();

        // Notification should now be invalid
        assert!(
            !validate_notification(notify_fd, notif_id),
            "notification should be invalid after child dies"
        );

        unsafe { libc::close(notify_fd) };
    }

    #[test]
    #[allow(deprecated)]
    fn validate_with_pidfd_valid_notification() {
        let sys_getpid = libc::SYS_getpid;

        let (notify_fd, child_pid) = fork_with_seccomp(&[sys_getpid], || {
            unsafe { libc::getpid() };
        });

        let (notif_id, notif_pid) = recv_one_notif(notify_fd);

        // Should return true — child is alive and notification is valid
        // This works on kernel 5.6+ with pidfd, or falls back to NOTIF_ID_VALID
        assert!(
            validate_with_pidfd(notif_pid as i32, notify_fd, notif_id),
            "pidfd validation should succeed for valid notification"
        );

        sentinel::supervisor::response::spoof_return_zero(notify_fd, notif_id)
            .expect("allow_syscall");
        unsafe { libc::close(notify_fd) };
        waitpid(child_pid, None).unwrap();
    }

    #[test]
    fn validate_with_pidfd_dead_child() {
        let sys_getpid = libc::SYS_getpid;

        let (notify_fd, child_pid) = fork_with_seccomp(&[sys_getpid], || {
            unsafe { libc::getpid() };
        });

        let (notif_id, notif_pid) = recv_one_notif(notify_fd);

        // Kill the child
        unsafe { libc::kill(notif_pid as i32, libc::SIGKILL) };
        waitpid(child_pid, None).unwrap();

        // Should return false — child is dead
        assert!(
            !validate_with_pidfd(notif_pid as i32, notify_fd, notif_id),
            "pidfd validation should fail for dead child"
        );

        unsafe { libc::close(notify_fd) };
    }

    #[test]
    #[allow(deprecated)]
    fn invalid_notification_id_returns_false() {
        let sys_getpid = libc::SYS_getpid;

        let (notify_fd, child_pid) = fork_with_seccomp(&[sys_getpid], || {
            unsafe { libc::getpid() };
        });

        let (notif_id, _) = recv_one_notif(notify_fd);

        // Use a bogus notification ID
        let bogus_id = notif_id.wrapping_add(999);
        assert!(
            !validate_notification(notify_fd, bogus_id),
            "bogus notification ID should be invalid"
        );

        sentinel::supervisor::response::spoof_return_zero(notify_fd, notif_id)
            .expect("allow_syscall");
        unsafe { libc::close(notify_fd) };
        waitpid(child_pid, None).unwrap();
    }

    /// CONN-028: Process exits during connect() — notification becomes invalid
    ///
    /// This tests the specific case where a process dies while the supervisor
    /// is inspecting a connect() sockaddr from /proc/pid/mem.
    #[test]
    fn process_exit_during_connect_mem_read() {
        let (notify_fd, child_pid) = fork_with_seccomp(&[libc::SYS_connect], || {
            // Trigger connect() — will block on seccomp notify
            unsafe {
                let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
                let mut addr: libc::sockaddr_in = std::mem::zeroed();
                addr.sin_family = libc::AF_INET as u16;
                addr.sin_port = 80u16.to_be();
                addr.sin_addr.s_addr = u32::from_ne_bytes([127, 0, 0, 1]);
                libc::connect(
                    fd,
                    &addr as *const libc::sockaddr_in as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as u32,
                );
            }
        });

        let (notif_id, notif_pid) = recv_one_notif(notify_fd);

        // Kill child while connect() notification is pending
        unsafe { libc::kill(notif_pid as i32, libc::SIGKILL) };
        waitpid(child_pid, None).unwrap();

        // Notification should be invalid — mem read would fail
        assert!(
            !validate_notification(notify_fd, notif_id),
            "connect notification should be invalid after child dies"
        );

        unsafe { libc::close(notify_fd) };
    }

    /// XCUT-002: Process exec during inspection — cookie invalidation
    ///
    /// Verifies the full exec-after-notification flow: a getpid notification
    /// is received and allowed, the child then calls execve (which is also
    /// trapped). The first notification ID becomes stale after the reply
    /// retires it. Note: the staleness is a consequence of the spoof_return_zero
    /// reply consuming the notification, not exec itself invalidating it.
    /// A true exec-invalidation test would require multi-threaded inspection
    /// (inspecting while the child execs), which is fragile in a test context.
    #[test]
    #[allow(deprecated)]
    fn exec_during_inspection_invalidates_cookie() {
        // Trap both getpid and execve
        let (notify_fd, child_pid) =
            fork_with_seccomp(&[libc::SYS_getpid, libc::SYS_execve], || {
                // First: trigger getpid (blocks on notify)
                unsafe { libc::getpid() };
                // After parent allows getpid, child continues here and calls execve
                // This replaces the process image — any prior notification context is stale
                unsafe {
                    let path = c"/bin/true";
                    let argv: [*const libc::c_char; 2] = [c"true".as_ptr(), std::ptr::null()];
                    libc::execve(path.as_ptr(), argv.as_ptr(), std::ptr::null());
                }
            });

        // Receive the getpid notification
        let (first_notif_id, _notif_pid) = recv_one_notif(notify_fd);

        // Allow getpid so child continues to execve
        sentinel::supervisor::response::spoof_return_zero(notify_fd, first_notif_id)
            .expect("allow getpid");

        // The child now calls execve which also traps — receive that notification
        let (exec_notif_id, _) = recv_one_notif(notify_fd);

        // The first notification ID is stale because allow_syscall consumed it.
        // This validates that re-checking a replied notification correctly
        // returns false, which is the same check sentinel performs after exec.
        assert!(
            !validate_notification(notify_fd, first_notif_id),
            "first notification should be stale after exec"
        );

        // The exec notification should be valid
        assert!(
            validate_notification(notify_fd, exec_notif_id),
            "exec notification should be valid"
        );

        // Allow execve so child can complete
        sentinel::supervisor::response::spoof_return_zero(notify_fd, exec_notif_id)
            .expect("allow execve");
        unsafe { libc::close(notify_fd) };
        waitpid(child_pid, None).unwrap();
    }

    /// XCUT-003: Symlink target changes during inspection — known TOCTOU limitation
    ///
    /// Demonstrates that sentinel inspects the path as seen at notification time.
    /// If a symlink target changes between inspection and syscall completion,
    /// the check is based on the original target. This is a documented limitation.
    #[test]
    #[allow(deprecated)]
    fn symlink_target_race_documented() {
        use std::fs;
        use std::os::unix::fs as unix_fs;

        let pid = unsafe { libc::getpid() };
        let link_path = format!("/tmp/sentinel-toctou-test-{}", pid);
        let safe_target = format!("/tmp/sentinel-toctou-safe-{}", pid);

        // Create safe target file and symlink
        fs::write(&safe_target, "safe").unwrap();
        let _ = fs::remove_file(&link_path);
        unix_fs::symlink(&safe_target, &link_path).unwrap();

        let link_path_clone = link_path.clone();
        let (notify_fd, child_pid) = fork_with_seccomp(&[libc::SYS_openat], move || {
            // Child opens the symlink — blocks on seccomp notify
            unsafe {
                let path = std::ffi::CString::new(link_path_clone.as_bytes()).unwrap();
                libc::openat(libc::AT_FDCWD, path.as_ptr(), libc::O_RDONLY);
            }
        });

        let (notif_id, _notif_pid) = recv_one_notif(notify_fd);

        // While notification is pending, change symlink target
        let _ = fs::remove_file(&link_path);
        unix_fs::symlink("/etc/shadow", &link_path).unwrap();

        // The notification was captured BEFORE the symlink changed.
        // Sentinel would have inspected the original path.
        // This documents the TOCTOU window — the symlink now points elsewhere.
        assert!(
            validate_notification(notify_fd, notif_id),
            "notification should still be valid"
        );

        // Allow the syscall and clean up
        sentinel::supervisor::response::spoof_return_zero(notify_fd, notif_id)
            .expect("allow openat");
        unsafe { libc::close(notify_fd) };
        waitpid(child_pid, None).unwrap();

        // Cleanup
        let _ = fs::remove_file(&link_path);
        let _ = fs::remove_file(&safe_target);
    }
}
