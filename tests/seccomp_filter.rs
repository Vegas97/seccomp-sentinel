//! Tests for seccomp BPF filter creation and notify fd setup.
//!
//! Tier 1 (pure logic): BPF program construction — runs on macOS + Linux.
//! Tier 2 (fork-based): Filter installation — Linux-only.

#[cfg(target_os = "linux")]
mod harness;

/// Tier 1: BPF program builder tests (cross-platform).
mod bpf_program {
    use sentinel::seccomp::filter::build_bpf_program;

    /// BPF program for N syscalls should have:
    /// 1 (arch load) + 2 (arch check) + 1 (nr load) + N (JEQ) + 1 (default) + 1 (NOTIFY) = N + 6
    #[test]
    fn instruction_count_matches_syscall_count() {
        let program = build_bpf_program(&[1, 2]).unwrap();
        assert_eq!(
            program.len(),
            8,
            "BPF program for 2 syscalls should have 8 instructions, got {}",
            program.len()
        );
    }

    #[test]
    fn single_syscall_produces_correct_length() {
        let program = build_bpf_program(&[1]).unwrap();
        assert_eq!(program.len(), 7);
    }

    #[test]
    fn empty_syscalls_produces_minimal_program() {
        let program = build_bpf_program(&[]).unwrap();
        // arch load + arch check (2) + nr load + default + NOTIFY = 6
        assert_eq!(program.len(), 6);
    }
}

/// Tier 2: Filter installation tests (Linux-only, fork-based).
#[cfg(target_os = "linux")]
mod install {
    use super::harness::seccomp_setup::fork_with_seccomp;

    /// Install filter targeting SYS_connect — notify fd returned is > 0.
    #[test]
    fn returns_valid_fd() {
        let syscalls = [libc::SYS_connect];
        let (notify_fd, _child_pid) = fork_with_seccomp(&syscalls, || {
            unsafe { libc::_exit(0) };
        });
        assert!(notify_fd > 0, "notify fd should be > 0, got {notify_fd}");
        unsafe { libc::close(notify_fd) };
    }

    /// Verify the notify fd is pollable (valid seccomp notify fd).
    /// Note: /proc/self/fdinfo "seccomp" field requires kernel 5.6+,
    /// so we verify via poll() which works on all supported kernels.
    #[test]
    fn fd_is_pollable_seccomp_notify() {
        let syscalls = [libc::SYS_connect];
        let (notify_fd, child_pid) = fork_with_seccomp(&syscalls, || {
            // Trigger connect to generate a notification
            unsafe {
                let sock = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
                let mut addr: libc::sockaddr_in = std::mem::zeroed();
                addr.sin_family = libc::AF_INET as u16;
                addr.sin_port = 80u16.to_be();
                addr.sin_addr.s_addr = u32::from_be_bytes([127, 0, 0, 1]).to_be();
                libc::connect(
                    sock,
                    &addr as *const libc::sockaddr_in as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as u32,
                );
                libc::close(sock);
            }
        });

        // Poll the notify fd — should have a pending notification
        let mut pfd = libc::pollfd {
            fd: notify_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let ret = unsafe { libc::poll(&mut pfd, 1, 5000) };
        assert!(
            ret > 0,
            "notify fd should be pollable with pending notification"
        );
        assert_ne!(
            pfd.revents & libc::POLLIN,
            0,
            "POLLIN should be set on notify fd"
        );

        unsafe { libc::close(notify_fd) };
        let _ = nix::sys::wait::waitpid(child_pid, None);
    }

    /// Multiple syscalls can be targeted in a single filter.
    #[test]
    fn multiple_syscalls_in_single_filter() {
        let syscalls = [libc::SYS_connect, libc::SYS_openat, libc::SYS_bind];
        let (notify_fd, _child_pid) = fork_with_seccomp(&syscalls, || {
            unsafe { libc::_exit(0) };
        });
        assert!(
            notify_fd > 0,
            "notify fd should be > 0 with multiple syscalls"
        );
        unsafe { libc::close(notify_fd) };
    }
}
