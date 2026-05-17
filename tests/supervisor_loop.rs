//! Tests for the supervisor event loop.
//!
//! Tier 2: Fork-based integration tests, Linux-only.

#[cfg(target_os = "linux")]
mod harness;

#[cfg(target_os = "linux")]
mod tests {
    use super::harness::seccomp_setup::fork_with_seccomp;
    use nix::sys::wait::waitpid;
    use sentinel::supervisor::event_loop::SupervisorLoop;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    /// Child calls connect() on a targeted socket — parent event loop receives
    /// notification with correct seccomp_notif.syscall == SYS_connect.
    #[test]
    #[allow(deprecated)]
    fn receives_notification_with_correct_syscall_nr() {
        let (notify_fd, child_pid) = fork_with_seccomp(&[libc::SYS_connect], || {
            // Trigger connect() — will block until parent responds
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

        let mut received_syscall = None;
        let mut sup = SupervisorLoop::new(notify_fd).expect("failed to create supervisor loop");
        sup.run_once(|notif| {
            received_syscall = Some(notif.data.nr);
            sentinel::supervisor::response::spoof_return_zero(notify_fd, notif.id)
        })
        .expect("run_once failed");

        assert_eq!(
            received_syscall,
            Some(libc::SYS_connect as i32),
            "expected SYS_connect notification"
        );

        unsafe { libc::close(notify_fd) };
        let _ = waitpid(child_pid, None);
    }

    /// Notification contains correct seccomp_notif.pid matching child PID.
    #[test]
    #[allow(deprecated)]
    fn notification_contains_correct_pid() {
        let (notify_fd, child_pid) = fork_with_seccomp(&[libc::SYS_connect], || unsafe {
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
        });

        let mut notif_pid = 0u32;
        let mut sup = SupervisorLoop::new(notify_fd).expect("failed to create supervisor loop");
        sup.run_once(|notif| {
            notif_pid = notif.pid;
            sentinel::supervisor::response::spoof_return_zero(notify_fd, notif.id)
        })
        .expect("run_once failed");

        assert_eq!(
            notif_pid,
            child_pid.as_raw() as u32,
            "notification pid should match child pid"
        );

        unsafe { libc::close(notify_fd) };
        let _ = waitpid(child_pid, None);
    }

    /// Loop exits cleanly when child exits without triggering a notification.
    ///
    /// Uses the shutdown flag to exit the loop rather than relying on epoll
    /// detecting a closed fd, which is not reliable across all kernels.
    #[test]
    fn exits_cleanly_when_child_exits_without_triggering() {
        let (notify_fd, child_pid) = fork_with_seccomp(&[libc::SYS_connect], || {
            // Child exits immediately without calling connect
        });

        let shutdown = Arc::new(AtomicBool::new(false));
        let mut sup = SupervisorLoop::new(notify_fd).expect("failed to create supervisor loop");

        // Wait for child to exit
        let _ = waitpid(child_pid, None);

        // Signal shutdown so run_with_shutdown returns instead of looping
        shutdown.store(true, Ordering::SeqCst);
        let result = sup.run_with_shutdown(&shutdown, |_notif| {
            panic!("handler should not be called — child never triggered a syscall");
        });

        assert!(result.is_ok(), "shutdown should exit cleanly");
        unsafe { libc::close(notify_fd) };
    }

    /// Loop exits cleanly on shutdown flag.
    #[test]
    fn exits_on_shutdown_flag() {
        let (notify_fd, child_pid) = fork_with_seccomp(&[libc::SYS_connect], || {
            // Child just sits — never triggers the syscall
            unsafe {
                libc::pause();
            }
        });

        let shutdown = Arc::new(AtomicBool::new(false));
        let mut sup = SupervisorLoop::new(notify_fd).expect("failed to create supervisor loop");

        // Set shutdown immediately
        shutdown.store(true, Ordering::SeqCst);
        let result = sup.run_with_shutdown(&shutdown, |_notif| {
            // Should never be called since we shut down first
            panic!("handler should not be called");
        });

        assert!(result.is_ok(), "shutdown should exit cleanly");

        unsafe { libc::close(notify_fd) };
        // Kill the child since it's paused
        unsafe { libc::kill(child_pid.as_raw(), libc::SIGKILL) };
        let _ = waitpid(child_pid, None);
    }
}
