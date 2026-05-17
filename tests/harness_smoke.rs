#[cfg(target_os = "linux")]
mod harness;

#[cfg(target_os = "linux")]
mod smoke_tests {
    use super::harness::seccomp_setup::fork_with_seccomp;
    use nix::sys::wait::waitpid;

    #[test]
    fn test_fork_with_seccomp_returns_valid_fd_and_pid() {
        let (notify_fd, child_pid) = fork_with_seccomp(&[libc::SYS_openat], || {
            // Trigger the watched syscall — blocks until parent responds (or fd closes)
            unsafe {
                libc::openat(libc::AT_FDCWD, c"/dev/null".as_ptr(), libc::O_RDONLY);
            }
        });

        assert!(notify_fd > 0, "notify_fd should be positive");
        assert!(child_pid.as_raw() > 0, "child_pid should be positive");

        // Verify a seccomp notification is pending on the fd
        let mut pollfd = libc::pollfd {
            fd: notify_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let ret = unsafe { libc::poll(&mut pollfd, 1, 5000) };
        assert!(
            ret > 0,
            "expected pending notification on notify_fd (poll timed out)"
        );
        assert_ne!(pollfd.revents & libc::POLLIN, 0, "POLLIN should be set");

        // Close notify_fd — child's syscall will fail with ENOSYS
        unsafe {
            libc::close(notify_fd);
        }

        // Reap child (exit code may be non-zero since we didn't respond to the notification)
        let _ = waitpid(child_pid, None);
    }
}
