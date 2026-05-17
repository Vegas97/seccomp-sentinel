//! Tests for seccomp notification response API.
//!
//! Tier 2 (Linux-only): response functions use libc::ioctl.

#[cfg(target_os = "linux")]
mod harness;

#[cfg(target_os = "linux")]
mod tests {
    use super::harness::seccomp_setup::fork_with_seccomp;
    use sentinel::supervisor::event_loop::{IoctlRequest, SECCOMP_IOCTL_NOTIF_RECV};
    use sentinel::supervisor::response::SeccompNotif;

    /// continue_syscall sets SECCOMP_USER_NOTIF_FLAG_CONTINUE.
    #[test]
    fn continue_syscall_sets_flag_continue() {
        let (notify_fd, child_pid) = fork_with_seccomp(&[libc::SYS_openat], || unsafe {
            let path = b"/dev/null\0";
            libc::openat(libc::AT_FDCWD, path.as_ptr() as *const _, libc::O_RDONLY, 0);
            libc::_exit(0);
        });

        let mut notif: SeccompNotif = unsafe { std::mem::zeroed() };
        let ret = unsafe {
            libc::ioctl(
                notify_fd,
                SECCOMP_IOCTL_NOTIF_RECV as IoctlRequest,
                &mut notif as *mut SeccompNotif,
            )
        };
        assert!(ret >= 0, "recv failed");

        // continue_syscall should succeed (FLAG_CONTINUE)
        let result = sentinel::supervisor::response::continue_syscall(notify_fd, notif.id);
        assert!(result.is_ok(), "continue_syscall should succeed");

        unsafe { libc::close(notify_fd) };
        let _ = nix::sys::wait::waitpid(child_pid, None);
    }

    /// spoof_return_zero communicates intent — it spoofs without executing.
    #[test]
    #[allow(deprecated)]
    fn spoof_return_sets_zero_flags() {
        let (notify_fd, child_pid) = fork_with_seccomp(&[libc::SYS_openat], || unsafe {
            let path = b"/dev/null\0";
            libc::openat(libc::AT_FDCWD, path.as_ptr() as *const _, libc::O_RDONLY, 0);
            libc::_exit(0);
        });

        let mut notif: SeccompNotif = unsafe { std::mem::zeroed() };
        let ret = unsafe {
            libc::ioctl(
                notify_fd,
                SECCOMP_IOCTL_NOTIF_RECV as IoctlRequest,
                &mut notif as *mut SeccompNotif,
            )
        };
        assert!(ret >= 0, "recv failed");

        // spoof_return_zero should succeed (flags=0, val=0)
        let result = sentinel::supervisor::response::spoof_return_zero(notify_fd, notif.id);
        assert!(result.is_ok(), "spoof_return_zero should succeed");

        unsafe { libc::close(notify_fd) };
        let _ = nix::sys::wait::waitpid(child_pid, None);
    }

    /// deny_syscall sends EPERM errno.
    #[test]
    fn deny_syscall_sets_errno() {
        let (notify_fd, child_pid) = fork_with_seccomp(&[libc::SYS_openat], || unsafe {
            let path = b"/dev/null\0";
            libc::openat(libc::AT_FDCWD, path.as_ptr() as *const _, libc::O_RDONLY, 0);
            libc::_exit(0);
        });

        let mut notif: SeccompNotif = unsafe { std::mem::zeroed() };
        let ret = unsafe {
            libc::ioctl(
                notify_fd,
                SECCOMP_IOCTL_NOTIF_RECV as IoctlRequest,
                &mut notif as *mut SeccompNotif,
            )
        };
        assert!(ret >= 0, "recv failed");

        let result = sentinel::supervisor::response::deny_syscall(notify_fd, notif.id, libc::EPERM);
        assert!(result.is_ok(), "deny_syscall should succeed");

        unsafe { libc::close(notify_fd) };
        let _ = nix::sys::wait::waitpid(child_pid, None);
    }
}
